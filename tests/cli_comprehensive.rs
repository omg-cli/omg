//! Broad CLI smoke and behavior contracts for OMG commands.

// These contracts use isolated mock package state and child-local configuration.
// Exercise each Linux backend build instead of silently selecting zero tests.
#![cfg(all(
    target_os = "linux",
    any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )
))]

pub mod common;

#[cfg(feature = "arch")]
#[path = "support/recovery_fixture.rs"]
mod recovery_fixture;

#[cfg(feature = "arch")]
#[path = "support/native_inventory_fixture.rs"]
mod native_inventory_fixture;

use clap::{CommandFactory, Parser};
use common::*;
use omg_lib::cli::Cli;

#[test]
fn slsa_cli_rejects_missing_issuer_before_rekor_query() {
    let result = run_omg(&[
        "audit",
        "slsa",
        "Cargo.toml",
        "--certificate-identity",
        "builder@example.invalid",
        "--certificate-oidc-issuer",
        "",
    ]);

    result.assert_failure();
    result.assert_stderr_contains("--certificate-oidc-issuer");
}

// Contamination is child-local. Both repositories are disposable.
#[test]
fn foreign_git_environment_cannot_redirect_fixture() {
    use std::path::Path;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        let output = fixture_git_command(dir).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
    fn snapshot(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        fn visit(root: &Path, dir: &Path, files: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(root, &path, files);
                } else {
                    files.push((
                        path.strip_prefix(root).unwrap().to_owned(),
                        std::fs::read(path).unwrap(),
                    ));
                }
            }
        }
        let mut files = Vec::new();
        visit(root, root, &mut files);
        files.sort();
        files
    }
    if let Some(target) = std::env::var_os("OMG_GIT_ISOLATION_CHILD") {
        let target = Path::new(&target);
        git(target, &["init", "-q", "--initial-branch=main"]);
        assert_fixture_git_identity(target);
        let discovered = git(target, &["rev-parse", "--show-toplevel"]);
        assert_eq!(
            Path::new(String::from_utf8(discovered.stdout).unwrap().trim())
                .canonicalize()
                .unwrap(),
            target.canonicalize().unwrap(),
            "direct Git child must discover the private fixture"
        );
        std::fs::write(target.join("fixture.txt"), "private bytes\n").unwrap();
        git(target, &["add", "fixture.txt"]);
        git(
            target,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-qm",
                "private fixture",
            ],
        );
        git(target, &["config", "fixture.identity", "private"]);
        run_omg_in_dir(&["hooks", "install"], target).assert_success();
        assert!(
            target.join(".git/hooks/pre-commit").exists(),
            "shared CLI Git descendant must write private hooks"
        );
        run_omg_in_dir(&["hooks", "uninstall"], target).assert_success();
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let foreign = root.path().join("foreign");
    let target = root.path().join("target");
    std::fs::create_dir(&foreign).unwrap();
    std::fs::create_dir(&target).unwrap();
    git(&foreign, &["init", "-q", "--initial-branch=foreign"]);
    assert_fixture_git_identity(&foreign);
    std::fs::write(foreign.join("foreign.txt"), "foreign bytes\n").unwrap();
    git(&foreign, &["add", "foreign.txt"]);
    git(
        &foreign,
        &[
            "-c",
            "user.name=Foreign",
            "-c",
            "user.email=foreign@example.invalid",
            "commit",
            "-qm",
            "foreign fixture",
        ],
    );
    let config = root.path().join("foreign-config");
    std::fs::write(&config, "[fixture]\n identity = foreign\n").unwrap();
    let config_before = std::fs::read(&config).unwrap();
    let before = snapshot(&foreign);
    for selectors in [true, false] {
        // Config-only contamination independently challenges shared CLI descendants.
        let mut child = Command::new(std::env::current_exe().unwrap());
        clear_git_environment(&mut child);
        child
            .args([
                "--exact",
                "foreign_git_environment_cannot_redirect_fixture",
                "--nocapture",
            ])
            .env("OMG_GIT_ISOLATION_CHILD", &target)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.hooksPath")
            .env("GIT_CONFIG_VALUE_0", foreign.join("foreign-hooks"))
            .env("GIT_CONFIG_GLOBAL", &config)
            .env("GIT_CONFIG_SYSTEM", &config)
            .env("GIT_CONFIG_NOSYSTEM", "0")
            .env("GIT_CEILING_DIRECTORIES", root.path());
        if selectors {
            child
                .env("GIT_DIR", foreign.join(".git"))
                .env("GIT_COMMON_DIR", foreign.join(".git"))
                .env("GIT_WORK_TREE", &foreign)
                .env("GIT_INDEX_FILE", foreign.join(".git/index"));
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "contaminated fixture subprocess failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            snapshot(&foreign),
            before,
            "foreign HEAD/config/index/worktree and hooks must remain byte-identical"
        );
        assert_eq!(std::fs::read(&config).unwrap(), config_before);
        std::fs::remove_dir_all(target.join(".git")).unwrap();
    }
}

#[test]
fn explicit_shortcut_uses_the_same_isolated_state_as_explicit_count() {
    for distro in ["arch", "debian", "fedora"] {
        let project = TestProject::for_distro(distro);
        project.mock_available("available-only", "9.0.0").unwrap();
        let backend = match distro {
            "arch" => "pacman",
            "fedora" => "dnf",
            _ => "apt",
        };
        let state = project
            .data_dir
            .path()
            .join(format!("mock_state_{backend}.json"));
        for expected in [&[][..], &["alpha", "git", "zulu"][..]] {
            // Deliberately insert out of order. Expected records come from the
            // fixture, never another product query or its reported count.
            if !expected.is_empty() {
                for name in ["zulu", "git", "alpha"] {
                    project.mock_install(name, "2.43.0").unwrap();
                }
            }
            let before = std::fs::read(&state).unwrap();
            for args in [
                &["--json", "explicit"][..],
                &["explicit", "--json", "--quiet"][..],
            ] {
                let listing = project.run(args);
                listing.assert_success();
                listing.assert_no_ansi();
                let payload: serde_json::Value = serde_json::from_str(&listing.stdout).unwrap();
                assert_eq!(
                    payload,
                    serde_json::json!({"packages": expected, "count": expected.len()})
                );
            }
            for command in [&["explicit", "--count"][..], &["ec"][..]] {
                let result = project.run(command);
                result.assert_success();
                assert_eq!(result.stdout.trim(), expected.len().to_string());
                let mut json_args = vec!["--json"];
                json_args.extend_from_slice(command);
                let json = project.run(&json_args);
                json.assert_success();
                json.assert_no_ansi();
                let actual: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
                assert_eq!(actual, serde_json::json!({"count": expected.len()}));
            }
            assert_eq!(
                std::fs::read(&state).unwrap(),
                before,
                "{distro}: read-only query changed package state"
            );
        }
        project.close_checked();
    }
}

#[cfg(feature = "arch")]
#[test]
fn mock_fedora_sync_does_not_start_aur_metadata_io() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    const {
        assert!(
            cfg!(debug_assertions),
            "mock CLI fixtures require a debug build"
        );
    }
    let fixture = tempfile::tempdir_in("/var/tmp").expect("private sync fixture");
    let home = fixture.path().join("home");
    std::fs::create_dir(&home).expect("private sync home");
    let original_cli = common::fixture_cli_path();
    if let Some(expected) = std::env::var_os("OMG_CONTRACT_EXPECTED_CLI") {
        let compiled = std::path::Path::new(env!("CARGO_BIN_EXE_omg"));
        if original_cli == compiled {
            assert_eq!(
                original_cli.canonicalize().unwrap(),
                std::path::Path::new(&expected).canonicalize().unwrap()
            );
        } else {
            assert_eq!(compiled, std::path::Path::new(&expected));
        }
    }
    let account = if omg_lib::core::is_root() {
        Some(
            nix::unistd::User::from_name("nobody")
                .expect("lookup ordinary user")
                .expect("ordinary user required for root test"),
        )
    } else {
        None
    };
    let cli = if let Some(account) = &account {
        assert_ne!(account.uid.as_raw(), 0);
        assert!(
            std::fs::symlink_metadata(&original_cli)
                .expect("CLI metadata")
                .is_file()
        );
        std::fs::set_permissions(fixture.path(), std::fs::Permissions::from_mode(0o755))
            .expect("ordinary user can traverse fixture");
        nix::unistd::chown(&home, Some(account.uid), Some(account.gid))
            .expect("assign only the private home to ordinary user");
        let copy = fixture.path().join("omg");
        std::fs::copy(&original_cli, &copy).expect("copy admitted CLI");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))
            .expect("ordinary user can execute CLI copy");
        assert_eq!(
            common::fixture_program_hash(&original_cli),
            common::fixture_program_hash(&copy)
        );
        copy
    } else {
        original_cli.clone()
    };
    let aur_metadata = home.join("cache/aur/_meta");
    assert!(!aur_metadata.exists());

    let proxy = recovery_fixture::RejectedProxy::new();
    let mut command = Command::new(
        omg_lib::core::privilege::root_controlled_program_path("timeout")
            .expect("trusted command timeout"),
    );
    command.args(["--kill-after=2s", "15s"]);
    if let Some(account) = &account {
        command
            .arg(
                omg_lib::core::privilege::root_controlled_program_path("setpriv")
                    .expect("trusted privilege drop"),
            )
            .args(["--clear-groups", "--no-new-privs"])
            .arg(format!("--reuid={}", account.uid))
            .arg(format!("--regid={}", account.gid));
    }
    command
        .arg(&cli)
        .arg("sync")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("OMG_CONFIG_DIR", home.join("config"))
        .env("OMG_DATA_DIR", home.join("data"))
        .env("OMG_CACHE_DIR", home.join("cache"))
        .env("OMG_TEST_MODE", "1")
        .env("OMG_TEST_DISTRO", "fedora")
        .env("OMG_DISABLE_DAEMON", "1")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .current_dir(&home);
    for (key, value) in proxy.env() {
        command.env(key, value);
    }
    let output = command.output().expect("run ordinary-user mock sync");
    assert!(
        output.status.success(),
        "sync failed: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !aur_metadata.exists(),
        "non-Arch sync created AUR metadata state at {}",
        aur_metadata.display()
    );
    assert_eq!(
        proxy.requests(),
        0,
        "non-Arch sync attempted network access"
    );
    assert_eq!(
        common::fixture_program_hash(&original_cli),
        common::fixture_program_hash(&cli)
    );
}

#[cfg(feature = "arch")]
#[test]
fn mock_arch_read_only_flags_keep_arch_semantics_without_native_access() {
    let project = TestProject::for_distro("arch");
    project.mock_install("bash", "5.2.0").unwrap();
    let state = project.data_dir.path().join("mock_state_pacman.json");
    let before = std::fs::read(&state).unwrap();

    let removal = project.run(&["remove", "--recursive", "--yes", "--dry-run", "bash"]);
    removal.assert_success();
    assert!(removal.stdout.contains("bash"));
    assert!(
        removal
            .stdout
            .contains("Additional unneeded dependencies would also be removed"),
        "recursive dry run omitted the dependency scope: {}",
        removal.combined_output()
    );

    let update = project.run(&["update", "--check", "--aur-only"]);
    update.assert_success();
    assert!(
        update.stdout.contains("AUR only"),
        "AUR-only check did not retain its selected scope: {}",
        update.combined_output()
    );
    assert_eq!(std::fs::read(&state).unwrap(), before);
    assert!(!project.data_dir.path().join("cache/aur/_meta").exists());
    project.close_checked();
}

#[test]
fn mock_clean_refuses_mutation_before_native_package_helpers() {
    for distro in ["arch", "debian", "fedora"] {
        let project = TestProject::for_distro(distro);
        project.mock_install("fixture-package", "1.0.0").unwrap();
        let backend = match distro {
            "arch" => "pacman",
            "fedora" => "dnf",
            _ => "apt",
        };
        let state = project
            .data_dir
            .path()
            .join(format!("mock_state_{backend}.json"));
        let before = std::fs::read(&state).unwrap();

        let cache = project.pacman_root.path().join("var/cache/pacman/pkg");
        std::fs::create_dir_all(&cache).unwrap();
        let older = cache.join("fixture-package-1.0-1-x86_64.pkg.tar.zst");
        let newer = cache.join("fixture-package-2.0-1-x86_64.pkg.tar.zst");
        std::fs::write(&older, b"older native cache archive").unwrap();
        std::fs::write(&newer, b"newer native cache archive").unwrap();

        for args in [
            &["clean", "--cache", "--yes"][..],
            &["clean", "--orphans", "--yes"][..],
        ] {
            let result = project.run(args);
            result.assert_failure();
            assert!(
                result.stderr.contains("Mock cleanup cannot mutate native"),
                "{distro}: wrong cleanup refusal: {}",
                result.combined_output()
            );
            assert_eq!(std::fs::read(&state).unwrap(), before);
            assert_eq!(
                std::fs::read(&older).unwrap(),
                b"older native cache archive"
            );
            assert_eq!(
                std::fs::read(&newer).unwrap(),
                b"newer native cache archive"
            );
        }

        let preview = project.run(&["clean", "--all", "--dry-run"]);
        if distro == "debian" {
            preview.assert_failure();
            assert!(
                preview.stderr.contains("not supported on the APT backend"),
                "{distro}: unsupported cleanup reported the wrong result: {}",
                preview.combined_output()
            );
        } else {
            preview.assert_success();
            assert!(preview.stdout.contains("No changes made (dry run)"));
            assert!(preview.stdout.contains("mock has no native archives"));
        }
        assert_eq!(std::fs::read(&state).unwrap(), before);
        assert_eq!(
            std::fs::read(&older).unwrap(),
            b"older native cache archive"
        );
        assert_eq!(
            std::fs::read(&newer).unwrap(),
            b"newer native cache archive"
        );
        project.close_checked();
    }
}

#[test]
fn prompt_counters_preserve_exact_counts_with_global_flags_and_reject_extra_arguments() {
    let project = TestProject::new();
    project.mock_install("counter-installed", "1.0.0").unwrap();
    project
        .mock_available("counter-installed", "2.0.0")
        .unwrap();
    project
        .mock_available("counter-available-only", "3.0.0")
        .unwrap();
    for (command, expected) in [("ec", 1), ("tc", 1), ("oc", 0), ("uc", 1)] {
        for args in [
            vec![command],
            vec!["--quiet", command],
            vec![command, "-q"],
            vec!["-vv", command],
        ] {
            let result = project.run(&args);
            result.assert_success();
            assert_eq!(result.stdout.trim(), expected.to_string(), "{args:?}");
        }
        for args in [
            vec!["--json", command],
            vec![command, "--json"],
            vec!["-q", command, "--json"],
        ] {
            let result = project.run(&args);
            result.assert_success();
            result.assert_no_ansi();
            let actual: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
            assert_eq!(actual, serde_json::json!({"count": expected}), "{args:?}");
        }
        let invalid = project.run(&[command, "unexpected-positional"]);
        invalid.assert_failure();
        assert!(
            invalid.stderr.contains("unexpected argument"),
            "{}",
            invalid.combined_output()
        );
        assert!(invalid.stdout.is_empty());
        let help = project.run(&[command, "--help"]);
        help.assert_success();
        assert!(help.stdout.contains(&format!("omg {command}")));
    }
    project.close_checked();
}

#[test]
fn search_json_preserves_exact_records_ranking_limits_and_package_state() {
    let distro = if cfg!(feature = "arch") {
        "arch"
    } else if cfg!(feature = "fedora") {
        "fedora"
    } else {
        "debian"
    };
    let project = TestProject::for_distro(distro);
    for (name, version) in [
        ("qprobe", "1.2.3"),
        ("qprobe-extra", "2.3.4"),
        ("addon-qprobe", "3.4.5"),
        ("unrelated", "4.5.6"),
    ] {
        project
            .mock_available(name, version)
            .expect("seed query fixture");
    }
    let backend = match distro {
        "arch" => "pacman",
        "fedora" => "dnf",
        _ => "apt",
    };
    let state = project
        .data_dir
        .path()
        .join(format!("mock_state_{backend}.json"));
    let before = std::fs::read(&state).expect("fixture state");
    // Independently specified exact > prefix > word-boundary ordering.
    let expected = [
        serde_json::json!({"name":"qprobe","version":"1.2.3","description":"","source":"Official"}),
        serde_json::json!({"name":"qprobe-extra","version":"2.3.4","description":"","source":"Official"}),
        serde_json::json!({"name":"addon-qprobe","version":"3.4.5","description":"","source":"Official"}),
    ];
    for command in ["search", "s"] {
        for limit in [0usize, 1, 2, 9] {
            for flags in [
                &[][..],
                &["--detailed", "--no-aur"][..],
                &["-d", "--quiet"][..],
            ] {
                let limit_arg = limit.to_string();
                let mut args = vec!["--json", command, "QPROBE", "-l", &limit_arg];
                args.extend_from_slice(flags);
                let result = project.run(&args);
                result.assert_success();
                result.assert_no_ansi();
                let actual: Vec<serde_json::Value> = serde_json::from_str(&result.stdout)
                    .expect("stdout must contain only the package JSON array");
                assert_eq!(actual, expected[..limit.min(expected.len())], "{args:?}");
                assert_eq!(
                    std::fs::read(&state).unwrap(),
                    before,
                    "search mutated package state: {args:?}"
                );
            }
        }
    }
    project.close_checked();
}

fn command_paths() -> Vec<Vec<String>> {
    fn collect(command: &clap::Command, prefix: &mut Vec<String>, paths: &mut Vec<Vec<String>>) {
        for subcommand in command.get_subcommands() {
            prefix.push(subcommand.get_name().to_string());
            paths.push(prefix.clone());
            collect(subcommand, prefix, paths);
            prefix.pop();
        }
    }

    let command = Cli::command();
    let mut paths = vec![Vec::new()];
    collect(&command, &mut Vec::new(), &mut paths);
    paths
}

#[test]
fn every_declared_command_renders_binary_help() {
    use std::fmt::Write as _;

    let paths = command_paths();
    let evidence_dir = std::env::var_os("OMG_CLI_SMOKE_EVIDENCE_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &evidence_dir {
        std::fs::create_dir_all(dir).expect("create CLI smoke evidence directory");
    }
    let mut index = String::from("command\texit\tstdout_bytes\tstderr_bytes\n");

    for path in paths {
        let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
        args.push("--help");
        let result = run_omg(&args);
        let command = if path.is_empty() {
            "omg".to_string()
        } else {
            format!("omg {}", path.join(" "))
        };
        assert!(
            result.success && result.stdout.contains("Usage:"),
            "`{command} --help` did not render help\nstdout: {}\nstderr: {}",
            result.stdout,
            result.stderr
        );

        if let Some(dir) = &evidence_dir {
            let filename = if path.is_empty() {
                "omg.txt".to_string()
            } else {
                format!("omg-{}.txt", path.join("-"))
            };
            let transcript = format!(
                "command: {command} --help\nexit: {}\n--- stdout ---\n{}--- stderr ---\n{}",
                result.exit_code, result.stdout, result.stderr
            );
            std::fs::write(dir.join(filename), transcript).expect("write CLI help transcript");
            writeln!(
                index,
                "{command}\t{}\t{}\t{}",
                result.exit_code,
                result.stdout.len(),
                result.stderr.len()
            )
            .expect("write CLI smoke index row");
        }
    }

    if let Some(dir) = evidence_dir {
        std::fs::write(dir.join("index.tsv"), index).expect("write CLI smoke index");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Safety {
    Read,
    IsolatedWrite,
    ControlledError,
    HelpBoundary,
    PackageMutation,
    ServiceMutation,
    Interactive,
}

impl Safety {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "read" => Self::Read,
            "isolated-write" => Self::IsolatedWrite,
            "controlled-error" => Self::ControlledError,
            "help-boundary" => Self::HelpBoundary,
            "package-mutation" => Self::PackageMutation,
            "service-mutation" => Self::ServiceMutation,
            "interactive" => Self::Interactive,
            other => {
                panic!("unknown safety class on behavior inventory line {line_number}: {other}")
            }
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::IsolatedWrite => "isolated-write",
            Self::ControlledError => "controlled-error",
            Self::HelpBoundary => "help-boundary",
            Self::PackageMutation => "package-mutation",
            Self::ServiceMutation => "service-mutation",
            Self::Interactive => "interactive",
        }
    }
}

#[test]
fn behavior_inventory_keeps_hook_and_workspace_assertions() {
    let cases = behavior_cases();
    for case in &cases {
        assert_eq!(Safety::parse(case.safety.as_str(), 1), case.safety);
    }
    for (id, assertion) in [
        ("hooks-install", Assertion::HooksInstalled),
        ("hooks-install-force", Assertion::HooksInstalled),
        ("workspace-run", Assertion::parse("local:workspace-run", 1)),
        (
            "workspace-check",
            Assertion::parse("local:workspace-check", 1),
        ),
        (
            "audit-log-flags",
            Assertion::parse("local:audit-log-flags", 1),
        ),
        (
            "workspace-init",
            Assertion::parse("workspace-init-state", 1),
        ),
        ("workspace-add", Assertion::parse("workspace-add-state", 1)),
        (
            "workspace-list",
            Assertion::parse("workspace-list-state", 1),
        ),
        (
            "workspace-remove",
            Assertion::parse("workspace-remove-state", 1),
        ),
        ("container-init", Assertion::ContainerInitScaffold),
        ("workspace-run-parallel-all", Assertion::WorkspaceAllOutput),
        ("update-fast", Assertion::UpdateFastOutput),
        ("update-turbo", Assertion::UpdateTurboOutput),
        ("daemon-foreground", Assertion::DaemonForegroundLifecycle),
        ("clean-orphans-native", Assertion::NativeOrphanRemoved),
        ("generate-man", Assertion::ManPagesGenerated),
        (
            "team-golden-create-flags",
            Assertion::parse("local:team-golden-create-flags", 1),
        ),
        ("audit-export", Assertion::parse("local:audit-export", 1)),
        (
            "audit-export-flags",
            Assertion::parse("local:audit-export-flags", 1),
        ),
        (
            "enterprise-audit-export",
            Assertion::parse("local:enterprise-audit-export", 1),
        ),
        (
            "enterprise-audit-export-flags",
            Assertion::EnterpriseAuditExportEvidence,
        ),
        (
            "team-compliance-export",
            Assertion::parse("local:team-compliance-export", 1),
        ),
    ] {
        let case = cases
            .iter()
            .find(|case| case.id == id)
            .expect("required behavioral case");
        assert!(
            case.assertions.contains(&assertion),
            "{id} lost its behavioral assertion"
        );
    }
}

#[test]
fn behavior_inventory_keeps_offline_refusal_assertions() {
    let cases = behavior_cases();
    for (id, assertion) in [
        ("diff", Assertion::parse("local:diff", 1)),
        ("diff-from", Assertion::parse("local:diff-from", 1)),
        ("self-update-version", Assertion::SelfUpdateDowngradeRefusal),
        ("env-share-missing-lock", Assertion::EnvShareMissingLock),
    ] {
        let case = cases
            .iter()
            .find(|case| case.id == id)
            .expect("required offline refusal case");
        assert!(
            case.runs_hermetically(),
            "{id} must run hermetically instead of being declared"
        );
        assert!(
            case.assertions.contains(&assertion),
            "{id} lost its offline refusal assertion"
        );
    }
}

#[test]
fn behavior_inventory_requires_native_rust_installation_proof() {
    let cases = behavior_cases();
    let case = cases
        .iter()
        .find(|case| case.id == "runtime-rust-install")
        .expect("required native Rust installation case");
    assert_eq!(case.args, ["use", "rust", "1.85.0"]);
    assert_eq!(case.safety, Safety::IsolatedWrite);
    assert_eq!(case.tiers, [Tier::Container]);
    assert_eq!(case.assertions, [Assertion::RuntimeRustInstalled]);
    assert_eq!(case.cleanup, Cleanup::TempdirDrop);
    assert!(!case.runs_hermetically());
}

/// Rows that need their own empty project directory.
///
/// The shared fixture captures an `omg.lock` (env-capture) and other state
/// early in the run, so missing-input refusals must not inherit it. CI init
/// variants also need separate destinations because the command deliberately
/// preserves an existing workflow instead of replacing it.
fn needs_isolated_fixture(case: &BehaviorCase) -> bool {
    case.owned_contract().is_some_and(|raw| {
        (raw.starts_with("local:") && case.id != "team-init")
            || matches!(
                raw,
                "missing-lock-ci-refusal"
                    | "missing-snapshot-refusal"
                    | "invalid-runtime-refusal"
                    | "missing-env-manifest-refusal"
                    | "daemon-status-missing-socket"
                    | "bash-completion-installed"
            )
    }) || matches!(
        case.id.as_str(),
        "diff"
            | "diff-from"
            | "env-export-missing-lock"
            | "env-plan-missing-manifest"
            | "env-share-missing-lock"
            | "ci-init"
            | "ci-init-advanced"
            | "enterprise-audit-export-flags"
    )
}

#[test]
fn missing_lock_rows_run_without_the_shared_fixture() {
    let cases = behavior_cases();
    for case in cases.iter().filter(|case| {
        case.assertions.contains(&Assertion::EnvShareMissingLock)
            || case.assertions.contains(&Assertion::DiffMissingLock)
            || matches!(
                case.owned_contract(),
                Some("local:diff" | "local:diff-from")
            )
    }) {
        assert!(
            needs_isolated_fixture(case),
            "{} asserts a missing-lock refusal and must run in an isolated fixture",
            case.id
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UxState {
    Pass,
    Declared,
}

impl UxState {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "pass" => Self::Pass,
            "declared" => Self::Declared,
            other => panic!(
                "unknown expected_ux state on behavior inventory line {line_number}: {other}"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tier {
    Hermetic,
    Container,
    Qemu,
    Pty,
    NestedContainer,
    Network,
    Credentialed,
}

impl Tier {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "hermetic" => Self::Hermetic,
            "container" => Self::Container,
            "qemu" => Self::Qemu,
            "pty" => Self::Pty,
            "nested-container" => Self::NestedContainer,
            "network" => Self::Network,
            "credentialed" => Self::Credentialed,
            other => {
                panic!("unknown execution tier on behavior inventory line {line_number}: {other}")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Distro {
    Arch,
    Debian,
    Ubuntu,
    Fedora,
}

impl Distro {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "arch" => Self::Arch,
            "debian" => Self::Debian,
            "ubuntu" => Self::Ubuntu,
            "fedora" => Self::Fedora,
            other => panic!("unknown distro on behavior inventory line {line_number}: {other}"),
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Arch => 0,
            Self::Debian => 1,
            Self::Ubuntu => 2,
            Self::Fedora => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseExpectation {
    Pass,
    ExpectedRejection,
    KnownDefect,
    Blocked,
    NotApplicable,
    Pending,
}

/// Expected exit codes per distribution, in [`Distro::index`] order.
/// A bare code (`0`) applies to every distro; backend-divergent rows spell
/// out all four (`arch:0,debian:1,ubuntu:1,fedora:1`, #303). Partial
/// matrices are rejected so a missing distro can never silently inherit
/// another's expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedExits([i32; 4]);

impl ExpectedExits {
    fn parse(raw: &str, line_number: usize) -> Self {
        if let Ok(code) = raw.parse::<i32>() {
            return Self([code; 4]);
        }
        let mut exits = [None; 4];
        for entry in raw.split(',') {
            let (distro, code) = entry.split_once(':').unwrap_or_else(|| {
                panic!(
                    "expected exit on behavior inventory line {line_number} must be a code or distro:code: {entry}"
                )
            });
            let distro = Distro::parse(distro, line_number);
            let slot = &mut exits[distro.index()];
            assert!(
                slot.is_none(),
                "duplicate distro exit on behavior inventory line {line_number}: {distro:?}"
            );
            *slot = Some(code.parse().unwrap_or_else(|error| {
                panic!("invalid exit code on behavior inventory line {line_number}: {error}")
            }));
        }
        let [Some(arch), Some(debian), Some(ubuntu), Some(fedora)] = exits else {
            panic!(
                "expected exits on behavior inventory line {line_number} must classify arch, debian, ubuntu, and fedora"
            );
        };
        Self([arch, debian, ubuntu, fedora])
    }

    const fn exit_for(self, distro: Distro) -> i32 {
        self.0[distro.index()]
    }
}

impl ReleaseExpectation {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "pass" => Self::Pass,
            "expected-rejection" => Self::ExpectedRejection,
            "known-defect" => Self::KnownDefect,
            "blocked" => Self::Blocked,
            "not-applicable" => Self::NotApplicable,
            "pending" => Self::Pending,
            other => panic!(
                "unknown release expectation on behavior inventory line {line_number}: {other}"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetExpectations {
    HermeticPass,
    ReleaseMatrix([ReleaseExpectation; 4]),
}

impl TargetExpectations {
    fn parse(raw: &str, line_number: usize) -> Self {
        if raw == "hermetic:pass" {
            return Self::HermeticPass;
        }

        let mut expectations = [None; 4];
        for entry in raw.split(',') {
            let (distro, expectation) = entry.split_once(':').unwrap_or_else(|| {
                panic!(
                    "release target on behavior inventory line {line_number} must be distro:expectation: {entry}"
                )
            });
            let distro = Distro::parse(distro, line_number);
            let slot = &mut expectations[distro.index()];
            assert!(
                slot.is_none(),
                "duplicate distro on behavior inventory line {line_number}: {distro:?}"
            );
            *slot = Some(ReleaseExpectation::parse(expectation, line_number));
        }

        let [Some(arch), Some(debian), Some(ubuntu), Some(fedora)] = expectations else {
            panic!(
                "release targets on behavior inventory line {line_number} must classify arch, debian, ubuntu, and fedora"
            );
        };
        Self::ReleaseMatrix([arch, debian, ubuntu, fedora])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Assertion {
    AuditSourceFailure,
    AuditFixRefusal,
    AuditSecretScoped,
    AuditSecretCritical,
    AuditEolState,
    LicenseAuditJson,
    LicenseAuditMitJson,
    LicenseAuditCsv,
    LicenseEnterpriseText,
    LicenseEnterpriseJson,
    SbomSourceFailure,
    SbomInventoryOnly,
    JsonStdout,
    Artifact(String),
    OwnedContract(String),
    Fingerprint(String),
    WorkspaceMissingTask,
    WorkspaceMissingLock,
    AuditLogFilteredExport,
    WorkspaceFilteredOutput,
    WorkspaceAllOutput,
    WorkspaceInitialized,
    WorkspaceProjectAdded,
    WorkspaceProjectListed,
    WorkspaceProjectRemoved,
    ContainerInitScaffold,
    ContainerInstallerDigestRefusal,
    CiGithubWorkflow,
    CiGithubWorkflowAdvanced,
    PackageDryRunInstall,
    PackageDryRunRemove,
    PackageDryRunRecursive,
    HooksInstalled,
    HooksAbsent,
    UpdateFastOutput,
    UpdateTurboOutput,
    DaemonForegroundLifecycle,
    SearchOfficialLimitThree,
    SearchOfficialTreeOutput,
    NativeTreeInstalled,
    NativeTreeAbsent,
    NativeAptTreeRollback,
    NativeOrphanRemoved,
    ContainerRunArgv,
    ContainerShellArgv,
    ContainerBuildArgv,
    SelfUpdateDowngradeRefusal,
    EnvShareMissingLock,
    DiffMissingLock,
    NativeCount,
    StatusNativeFast,
    StatusNativeFull,
    OutdatedNativeCount,
    OutdatedJsonNativeCount,
    DoctorNativeBackend,
    DoctorCapabilityCleanup,
    DoctorEolState,
    DoctorNetworkState,
    DoctorNetworkLiveState,
    InfoNativePackage,
    ConfigSetPersisted,
    ConfigGetPersisted,
    ConfigListPersisted,
    ConfigValidatePersisted,
    ConfigPathIsolated,
    ConfigResetDefaults,
    GoldenPathCreated,
    GoldenPathListed,
    GoldenPathDeleted,
    GoldenPathFlags,
    PrivacyOptedOut,
    PrivacyStatusDisabled,
    PrivacyOptedIn,
    PrivacyStatusEnabled,
    RuntimeVersionRemoved,
    RuntimeListState,
    RuntimeSwitchState,
    RuntimeRustInstalled,
    TaskExecuted,
    WatchTaskRerun,
    ParallelTasksExecuted,
    AllTasksExecuted,
    ManPagesGenerated,
    AuditExportAbsoluteRefusal,
    EnterpriseAuditExportEvidence,
    TeamComplianceNoReport,
}

impl Assertion {
    fn parse(raw: &str, line_number: usize) -> Self {
        if let Some(case) = raw.strip_prefix("local:") {
            assert!(
                local_contract_ids().contains(case),
                "unknown local oracle contract on inventory line {line_number}: {raw}"
            );
            return Self::OwnedContract(raw.to_string());
        }
        if matches!(
            raw,
            "search-firefox-results"
                | "missing-snapshot-refusal"
                | "missing-lock-ci-refusal"
                | "ci-cache-paths"
                | "invalid-runtime-refusal"
                | "bash-hook-behavior"
                | "workspace-init-state"
                | "workspace-add-state"
                | "workspace-second-state"
                | "workspace-remove-state"
                | "workspace-list-state"
                | "workspace-status-state"
                | "daemon-status-missing-socket"
                | "bash-completion-stdout"
                | "bash-completion-installed"
                | "completion-env-capture"
                | "missing-env-manifest-refusal"
        ) {
            return Self::OwnedContract(raw.to_string());
        }
        if let Some(case) = raw.strip_prefix("fingerprint:") {
            assert!(
                matches!(
                    case,
                    "snapshot-create"
                        | "migrate-export"
                        | "migrate-import"
                        | "env-capture"
                        | "env-check"
                        | "team-status"
                        | "team-push"
                        | "team-pull"
                ),
                "unknown fingerprint assertion on inventory line {line_number}: {raw}"
            );
            return Self::Fingerprint(case.to_string());
        }
        match raw {
            "audit-source-failure" => Self::AuditSourceFailure,
            "audit-fix-refusal" => Self::AuditFixRefusal,
            "audit-secret-scoped" => Self::AuditSecretScoped,
            "audit-secret-critical" => Self::AuditSecretCritical,
            "audit-eol-state" => Self::AuditEolState,
            "license-audit-json" => Self::LicenseAuditJson,
            "license-audit-mit-json" => Self::LicenseAuditMitJson,
            "license-audit-csv" => Self::LicenseAuditCsv,
            "license-enterprise-text" => Self::LicenseEnterpriseText,
            "license-enterprise-json" => Self::LicenseEnterpriseJson,
            "sbom-source-failure" => Self::SbomSourceFailure,
            "sbom-inventory-only" => Self::SbomInventoryOnly,
            "json-stdout" => Self::JsonStdout,
            "workspace-missing-task" => Self::WorkspaceMissingTask,
            "workspace-missing-lock" => Self::WorkspaceMissingLock,
            "audit-log-filtered-export" => Self::AuditLogFilteredExport,
            "workspace-filtered-output" => Self::WorkspaceFilteredOutput,
            "workspace-all-output" => Self::WorkspaceAllOutput,
            "workspace-initialized" => Self::WorkspaceInitialized,
            "workspace-project-added" => Self::WorkspaceProjectAdded,
            "workspace-project-listed" => Self::WorkspaceProjectListed,
            "workspace-project-removed" => Self::WorkspaceProjectRemoved,
            "container-init-scaffold" => Self::ContainerInitScaffold,
            "container-installer-digest-refusal" => Self::ContainerInstallerDigestRefusal,
            "ci-github-workflow" => Self::CiGithubWorkflow,
            "ci-github-workflow-advanced" => Self::CiGithubWorkflowAdvanced,
            "package-dry-run-install" => Self::PackageDryRunInstall,
            "package-dry-run-remove" => Self::PackageDryRunRemove,
            "package-dry-run-recursive" => Self::PackageDryRunRecursive,
            "hooks-installed" => Self::HooksInstalled,
            "hooks-absent" => Self::HooksAbsent,
            "update-fast-output" => Self::UpdateFastOutput,
            "update-turbo-output" => Self::UpdateTurboOutput,
            "daemon-foreground-lifecycle" => Self::DaemonForegroundLifecycle,
            "search-official-limit-three" => Self::SearchOfficialLimitThree,
            "search-official-tree-output" => Self::SearchOfficialTreeOutput,
            "native-tree-installed" => Self::NativeTreeInstalled,
            "native-tree-absent" => Self::NativeTreeAbsent,
            "native-apt-tree-rollback" => Self::NativeAptTreeRollback,
            "native-apt-orphan-removed" | "native-orphan-removed" => Self::NativeOrphanRemoved,
            "container-run-argv" => Self::ContainerRunArgv,
            "container-shell-argv" => Self::ContainerShellArgv,
            "container-build-argv" => Self::ContainerBuildArgv,
            "self-update-downgrade-refusal" => Self::SelfUpdateDowngradeRefusal,
            "env-share-missing-lock" => Self::EnvShareMissingLock,
            "diff-missing-lock" => Self::DiffMissingLock,
            "native-count" => Self::NativeCount,
            "status-native-fast" => Self::StatusNativeFast,
            "status-native-full" => Self::StatusNativeFull,
            "outdated-native-count" => Self::OutdatedNativeCount,
            "outdated-json-native-count" => Self::OutdatedJsonNativeCount,
            "doctor-native-backend" => Self::DoctorNativeBackend,
            "doctor-capability-cleanup" => Self::DoctorCapabilityCleanup,
            "doctor-eol-state" => Self::DoctorEolState,
            "doctor-network-state" => Self::DoctorNetworkState,
            "doctor-network-live-state" => Self::DoctorNetworkLiveState,
            "info-native-package" => Self::InfoNativePackage,
            "config-set-persisted" => Self::ConfigSetPersisted,
            "config-get-persisted" => Self::ConfigGetPersisted,
            "config-list-persisted" => Self::ConfigListPersisted,
            "config-validate-persisted" => Self::ConfigValidatePersisted,
            "config-path-isolated" => Self::ConfigPathIsolated,
            "config-reset-defaults" => Self::ConfigResetDefaults,
            "golden-path-created" => Self::GoldenPathCreated,
            "golden-path-listed" => Self::GoldenPathListed,
            "golden-path-deleted" => Self::GoldenPathDeleted,
            "golden-path-flags" => Self::GoldenPathFlags,
            "privacy-opted-out" => Self::PrivacyOptedOut,
            "privacy-status-disabled" => Self::PrivacyStatusDisabled,
            "privacy-opted-in" => Self::PrivacyOptedIn,
            "privacy-status-enabled" => Self::PrivacyStatusEnabled,
            "runtime-version-removed" => Self::RuntimeVersionRemoved,
            "runtime-list-state" => Self::RuntimeListState,
            "runtime-switch-state" => Self::RuntimeSwitchState,
            "runtime-rust-installed" => Self::RuntimeRustInstalled,
            "task-executed" => Self::TaskExecuted,
            "watch-task-rerun" => Self::WatchTaskRerun,
            "parallel-tasks-executed" => Self::ParallelTasksExecuted,
            "all-tasks-executed" => Self::AllTasksExecuted,
            "man-pages-generated" => Self::ManPagesGenerated,
            "audit-export-absolute-refusal" => Self::AuditExportAbsoluteRefusal,
            "enterprise-audit-export-evidence" => Self::EnterpriseAuditExportEvidence,
            "team-compliance-no-report" => Self::TeamComplianceNoReport,
            _ => match Self::parse_artifact_path(raw) {
                Ok(relative) => Self::Artifact(relative),
                Err(reason) => panic!(
                    "artifact assertion on behavior inventory line {line_number} must be `artifact:<root-relative path>` without traversal ({reason}): {raw}"
                ),
            },
        }
    }

    fn parse_artifact_path(raw: &str) -> Result<String, String> {
        let relative = raw
            .strip_prefix("artifact:")
            .ok_or_else(|| "missing `artifact:` prefix".to_string())?;
        let path = std::path::Path::new(relative);
        if relative.is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
            || relative
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
        {
            return Err(
                "path must be relative with no root, prefix, `.`, `..`, or empty components"
                    .to_string(),
            );
        }
        Ok(relative.to_string())
    }
}

/// Read the closed contract set from the same Python owner embedded in this test.
/// Parsing its literal declarations avoids accepting arbitrary `local:*` tokens.
fn local_contract_ids() -> &'static std::collections::HashSet<String> {
    static IDS: std::sync::OnceLock<std::collections::HashSet<String>> = std::sync::OnceLock::new();
    IDS.get_or_init(|| {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new("python3")
            .args(["-c", "import ast,json,sys\ntree=ast.parse(sys.stdin.read())\nvalues={node.targets[0].id:node.value for node in tree.body if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('REFUSALS','OUTPUTS')}\nassert set(values)=={'REFUSALS','OUTPUTS'} and isinstance(values['REFUSALS'],ast.Dict)\nrefusals={ast.literal_eval(key) for key in values['REFUSALS'].keys}\noutputs=ast.literal_eval(values['OUTPUTS'])\nassert all(isinstance(name,str) for name in refusals|outputs)\nprint(json.dumps(sorted(refusals|outputs)))"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().expect("parse the local oracle's declared contract set");
        child.stdin.take().expect("oracle declaration input")
            .write_all(include_bytes!("../scripts/qemu-local-oracle.py"))
            .expect("write embedded oracle source");
        let output = child.wait_with_output().expect("read oracle declaration result");
        assert!(output.status.success(), "invalid local oracle declarations: {}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice(&output.stdout).expect("local oracle contract names")
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cleanup {
    TempdirDrop,
    None,
    ContainerPrune,
    HostStateRestore,
    VmRevert,
    DaemonStop,
}

impl Cleanup {
    fn parse(raw: &str, line_number: usize) -> Self {
        match raw {
            "tempdir-drop" => Self::TempdirDrop,
            "none" => Self::None,
            "container-prune" => Self::ContainerPrune,
            "host-state-restore" => Self::HostStateRestore,
            "vm-revert" => Self::VmRevert,
            "daemon-stop" => Self::DaemonStop,
            other => {
                panic!("unknown cleanup scope on behavior inventory line {line_number}: {other}")
            }
        }
    }
}

#[derive(Debug)]
struct BehaviorCase {
    id: String,
    line: usize,
    args: Vec<String>,
    safety: Safety,
    expected_exit: Option<ExpectedExits>,
    expected_ux: UxState,
    requires: Vec<String>,
    tiers: Vec<Tier>,
    targets: TargetExpectations,
    assertions: Vec<Assertion>,
    cleanup: Cleanup,
}

impl BehaviorCase {
    fn validate_schema(&self) {
        for assertion in &self.assertions {
            if let Assertion::OwnedContract(raw) = assertion
                && let Some(owner_case) = raw.strip_prefix("local:")
            {
                assert_eq!(
                    owner_case, self.id,
                    "case {} on line {} must use its own local oracle fixture",
                    self.id, self.line
                );
            }
        }
        assert!(
            !self.tiers.is_empty(),
            "case {} on line {}: execution tiers cannot be empty",
            self.id,
            self.line
        );
        let unique_tiers: std::collections::HashSet<Tier> = self.tiers.iter().copied().collect();
        assert_eq!(
            unique_tiers.len(),
            self.tiers.len(),
            "case {} on line {}: execution tiers must be unique",
            self.id,
            self.line
        );

        match self.expected_ux {
            UxState::Pass => {
                assert!(
                    self.expected_exit.is_some(),
                    "case {} on line {}: executable rows must declare an expected exit code",
                    self.id,
                    self.line
                );
                if self.runs_hermetically() {
                    assert_eq!(
                        self.targets,
                        TargetExpectations::HermeticPass,
                        "case {} on line {}: hermetic rows must target hermetic:pass",
                        self.id,
                        self.line
                    );
                    assert_eq!(
                        self.cleanup,
                        Cleanup::TempdirDrop,
                        "case {} on line {}: hermetic rows clean up by dropping the tempdir fixture",
                        self.id,
                        self.line
                    );
                    assert!(
                        !matches!(
                            self.safety,
                            Safety::PackageMutation | Safety::ServiceMutation | Safety::Interactive
                        ),
                        "case {} on line {}: mutation and interactive cases cannot run hermetically",
                        self.id,
                        self.line
                    );
                } else {
                    let TargetExpectations::ReleaseMatrix(expectations) = &self.targets else {
                        panic!(
                            "case {} on line {}: non-hermetic executable rows need release expectations",
                            self.id, self.line
                        );
                    };
                    assert!(
                        expectations
                            .iter()
                            .all(|expectation| *expectation != ReleaseExpectation::Pending),
                        "case {} on line {}: executable release expectations cannot remain pending",
                        self.id,
                        self.line
                    );
                }
            }
            UxState::Declared => {
                assert!(
                    !self.tiers.contains(&Tier::Hermetic),
                    "case {} on line {}: declaration rows must name non-hermetic tiers",
                    self.id,
                    self.line
                );
                assert!(
                    self.expected_exit.is_none(),
                    "case {} on line {}: declaration rows cannot claim an exit code",
                    self.id,
                    self.line
                );
                let TargetExpectations::ReleaseMatrix(expectations) = &self.targets else {
                    panic!(
                        "case {} on line {}: declaration rows need release expectations",
                        self.id, self.line
                    );
                };
                assert!(
                    expectations
                        .iter()
                        .all(|expectation| *expectation == ReleaseExpectation::Pending),
                    "case {} on line {}: declaration rows must remain pending until executed",
                    self.id,
                    self.line
                );
                assert!(
                    self.cleanup != Cleanup::TempdirDrop,
                    "case {} on line {}: declaration rows do not use hermetic cleanup",
                    self.id,
                    self.line
                );
            }
        }
    }

    fn runs_hermetically(&self) -> bool {
        self.tiers == [Tier::Hermetic] && self.expected_ux == UxState::Pass
    }

    fn owned_contract(&self) -> Option<&str> {
        self.assertions
            .iter()
            .find_map(|assertion| match assertion {
                Assertion::OwnedContract(raw) => Some(raw.as_str()),
                _ => None,
            })
    }
}

const BEHAVIOR_INVENTORY_HEADER: &str = "case\targs_json\tsafety\texpected_exit\texpected_ux\trequires\ttier\ttargets\tassertions\tcleanup";

fn behavior_cases() -> Vec<BehaviorCase> {
    let mut lines = include_str!("cli_behavior_inventory.tsv").lines();
    assert_eq!(
        lines.next(),
        Some(BEHAVIOR_INVENTORY_HEADER),
        "behavior inventory header must match the ten-column contract exactly"
    );
    lines
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(line_index, line)| {
            let line_number = line_index + 2;
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                fields.len(),
                10,
                "behavior inventory line {line_number} must have ten columns (case, args_json, safety, expected_exit, expected_ux, requires, tier, targets, assertions, cleanup): {line}"
            );
            let expected_exit = if fields[3] == "-" {
                None
            } else {
                Some(ExpectedExits::parse(fields[3], line_number))
            };
            let case = BehaviorCase {
                id: fields[0].to_string(),
                line: line_number,
                args: serde_json::from_str(fields[1]).unwrap_or_else(|error| {
                    panic!("invalid args JSON on behavior inventory line {line_number}: {error}")
                }),
                safety: Safety::parse(fields[2], line_number),
                expected_exit,
                expected_ux: UxState::parse(fields[4], line_number),
                requires: if fields[5] == "-" {
                    Vec::new()
                } else {
                    fields[5]
                        .split(',')
                        .map(str::to_string)
                        .collect()
                },
                tiers: fields[6]
                    .split(',')
                    .map(|raw| Tier::parse(raw, line_number))
                    .collect(),
                targets: TargetExpectations::parse(fields[7], line_number),
                assertions: if fields[8] == "-" {
                    Vec::new()
                } else {
                    fields[8]
                        .split(',')
                        .map(|raw| Assertion::parse(raw, line_number))
                        .collect()
                },
                cleanup: Cleanup::parse(fields[9], line_number),
            };
            case.validate_schema();
            case
        })
        .collect()
}

// `self-update --version` shares Clap's generated version argument ID, but the
// command disables the generated flag.
fn declared_long_flags() -> Vec<(Vec<String>, String)> {
    fn collect(
        command: &clap::Command,
        prefix: &mut Vec<String>,
        flags: &mut Vec<(Vec<String>, String)>,
    ) {
        for argument in command.get_arguments() {
            if argument.get_id() == "help"
                || (argument.get_id() == "version" && !command.is_disable_version_flag_set())
            {
                continue;
            }
            if let Some(long_flag) = argument.get_long() {
                flags.push((prefix.clone(), long_flag.to_string()));
            }
        }
        for subcommand in command.get_subcommands() {
            prefix.push(subcommand.get_name().to_string());
            collect(subcommand, prefix, flags);
            prefix.pop();
        }
    }

    let command = Cli::command();
    let mut flags = Vec::new();
    collect(&command, &mut Vec::new(), &mut flags);
    flags
}

fn global_long_flags() -> Vec<String> {
    Cli::command()
        .get_arguments()
        .filter(|argument| {
            argument.is_global_set()
                && argument.get_long().is_some()
                && !matches!(argument.get_id().as_str(), "help" | "version")
        })
        .filter_map(|argument| argument.get_long().map(str::to_string))
        .collect()
}

fn command_args_without_global_flags(args: &[String]) -> &[String] {
    let globals: Vec<String> = global_long_flags()
        .iter()
        .map(|flag| format!("--{flag}"))
        .collect();
    let command_index = args
        .iter()
        .position(|arg| !globals.contains(arg))
        .unwrap_or(args.len());
    &args[command_index..]
}

#[test]
fn behavior_inventory_covers_every_declared_command() {
    let cases = behavior_cases();
    let executable: Vec<&BehaviorCase> = cases
        .iter()
        .filter(|case| case.expected_ux == UxState::Pass)
        .collect();

    let missing: Vec<String> = command_paths()
        .into_iter()
        .filter(|path| !path.is_empty())
        .filter(|path| {
            !executable
                .iter()
                .any(|case| normalized_command_path(&case.args).starts_with(path.as_slice()))
        })
        .map(|path| format!("omg {}", path.join(" ")))
        .collect();
    assert!(
        missing.is_empty(),
        "declared commands missing behavior cases: {missing:?}"
    );
}

#[test]
fn behavior_inventory_covers_every_declared_long_flag() {
    let cases = behavior_cases();
    let contract_args: Vec<(Vec<String>, &Vec<String>)> = cases
        .iter()
        .map(|case| (normalized_command_path(&case.args), &case.args))
        .collect();

    let covered = |flag_path: &[String], flag: &str| {
        let needle = format!("--{flag}");
        contract_args.iter().any(|(path, args)| {
            args.contains(&needle) && (flag_path.is_empty() || path.as_slice() == flag_path)
        })
    };

    let missing: Vec<String> = declared_long_flags()
        .iter()
        .filter(|(path, flag)| !covered(path, flag))
        .map(|(path, flag)| format!("omg {} --{flag}", path.join(" ")))
        .collect();
    assert!(
        missing.is_empty(),
        "declared long flags missing contract rows:\n{}",
        missing.join("\n")
    );
}

#[test]
fn behavior_inventory_contract_keys_are_unique() {
    let cases = behavior_cases();
    let mut ids = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::<(Vec<String>, Vec<String>, Vec<String>)>::new();
    for case in &cases {
        assert!(
            ids.insert(case.id.clone()),
            "duplicate case id {} on line {}",
            case.id,
            case.line
        );
        let key = (
            normalized_command_path(&case.args),
            case.args.clone(),
            case.requires.clone(),
        );
        assert!(
            keys.insert(key),
            "duplicate contract key (command path, args, prerequisites) for case {} on line {}",
            case.id,
            case.line
        );
    }
}

#[test]
fn behavior_inventory_prerequisites_resolve_to_earlier_rows() {
    let cases = behavior_cases();
    let mut seen = std::collections::HashSet::new();
    for case in &cases {
        for prerequisite in &case.requires {
            assert!(
                seen.contains(prerequisite),
                "case {} on line {} requires {prerequisite}, which is not an earlier case",
                case.id,
                case.line
            );
        }
        seen.insert(case.id.clone());
    }
}

fn normalized_command_path(args: &[String]) -> Vec<String> {
    let stripped = command_args_without_global_flags(args);
    command_paths()
        .into_iter()
        .filter(|path| !path.is_empty() && stripped.starts_with(path.as_slice()))
        .max_by_key(Vec::len)
        .unwrap_or_default()
}

#[test]
fn behavior_inventory_header_matches_the_ten_column_contract() {
    assert_eq!(
        include_str!("cli_behavior_inventory.tsv").lines().next(),
        Some(BEHAVIOR_INVENTORY_HEADER),
        "behavior inventory must open with the exact ten-column header"
    );
}

#[test]
fn behavior_inventory_doctor_turbo_retains_guest_capability_contract() {
    let case = behavior_cases()
        .into_iter()
        .find(|case| case.id == "doctor-turbo")
        .expect("Doctor turbo guest contract");
    assert_eq!(case.args, ["doctor", "--turbo"]);
    assert_eq!(case.safety, Safety::IsolatedWrite);
    assert_eq!(case.tiers, [Tier::Container]);
    assert_eq!(case.expected_ux, UxState::Pass);
    assert_eq!(
        case.expected_exit
            .expect("zero guest exit")
            .exit_for(Distro::Arch),
        0
    );
    assert_eq!(case.assertions, [Assertion::DoctorCapabilityCleanup]);
    assert_eq!(case.cleanup, Cleanup::TempdirDrop);
    assert!(!case.runs_hermetically());
}

#[test]
fn behavior_inventory_artifact_parser_rejects_escaping_paths() {
    for raw in ["artifact:/etc", "artifact:../x", "artifact:a/../x"] {
        assert!(
            Assertion::parse_artifact_path(raw).is_err(),
            "artifact parser must reject {raw}"
        );
    }
    assert_eq!(
        Assertion::parse_artifact_path("artifact:manifest.json").as_deref(),
        Ok("manifest.json")
    );
}

#[test]
fn behavior_inventory_named_contracts_are_not_artifact_paths() {
    for raw in [
        "search-firefox-results",
        "workspace-init-state",
        "bash-completion-stdout",
        "local:diff",
        "local:team-golden-create-flags",
    ] {
        assert!(
            !matches!(Assertion::parse(raw, 1), Assertion::Artifact(_)),
            "named contract {raw} must retain its owner and identity"
        );
    }
}

#[test]
fn behavior_inventory_rejects_unknown_owner_contracts_and_wrong_fixture_binding() {
    for raw in [
        "local:",
        "local:not-a-real-command",
        "arbitrary-output-check",
    ] {
        assert!(
            std::panic::catch_unwind(|| Assertion::parse(raw, 1)).is_err(),
            "unknown contract {raw} must not be treated as verified"
        );
    }
    let mut case = behavior_cases()
        .into_iter()
        .find(|case| case.id == "stats")
        .expect("stats fixture");
    case.assertions = vec![Assertion::parse("local:diff", case.line)];
    assert!(
        std::panic::catch_unwind(|| case.validate_schema()).is_err(),
        "an existing local contract must remain bound to its own row"
    );
}

#[test]
#[cfg(feature = "arch")]
fn owned_contracts_reject_empty_success_and_wrong_refusal() {
    for (raw, code, stderr) in [
        ("local:stats", 0, ""),
        ("local:diff", 1, "Error: unrelated permission refusal"),
        ("bash-completion-stdout", 0, ""),
        ("workspace-init-state", 0, ""),
    ] {
        let project = TestProject::for_distro("arch");
        let (home, path) = prepare_behavior_fixture(&project);
        let cache = project.data_dir.path().join("cache");
        let environment = [
            ("HOME", home.as_str()),
            ("PATH", path.as_str()),
            ("OMG_DATA_DIR", project.data_dir.path().to_str().unwrap()),
            (
                "OMG_CONFIG_DIR",
                project.config_dir.path().to_str().unwrap(),
            ),
            ("OMG_CACHE_DIR", cache.to_str().unwrap()),
            ("OMG_DISABLE_DAEMON", "1"),
        ];
        prepare_owned_contract(&project, raw, &environment);
        assert!(
            check_owned_contract(&project, &environment, "read", raw, code, "", stderr).is_err(),
            "{raw} silently accepted an empty success or the wrong refusal cause"
        );
    }
}

#[test]
fn behavior_inventory_release_targets_classify_every_distro_once() {
    let valid = "arch:pending,debian:pending,ubuntu:pending,fedora:pending";
    assert!(matches!(
        TargetExpectations::parse(valid, 1),
        TargetExpectations::ReleaseMatrix(_)
    ));
    for invalid in [
        "arch:pending,debian:pending,ubuntu:pending",
        "arch:pending,arch:pending,ubuntu:pending,fedora:pending",
    ] {
        assert!(
            std::panic::catch_unwind(|| TargetExpectations::parse(invalid, 1)).is_err(),
            "release target parser must reject {invalid}"
        );
    }
}

#[test]
fn behavior_inventory_expected_exits_support_per_distro_overrides() {
    // Bare codes apply to every distro, preserving the existing contract.
    let uniform = ExpectedExits::parse("0", 1);
    for distro in [Distro::Arch, Distro::Debian, Distro::Ubuntu, Distro::Fedora] {
        assert_eq!(uniform.exit_for(distro), 0);
    }
    // #303: backends that gracefully refuse an Arch-only operation record
    // the refusal per distro while arch keeps passing.
    let split = ExpectedExits::parse("arch:0,debian:1,ubuntu:1,fedora:1", 1);
    assert_eq!(split.exit_for(Distro::Arch), 0);
    assert_eq!(split.exit_for(Distro::Debian), 1);
    assert_eq!(split.exit_for(Distro::Ubuntu), 1);
    assert_eq!(split.exit_for(Distro::Fedora), 1);
    for invalid in [
        "arch:0,debian:1,ubuntu:1",
        "arch:0,arch:1,debian:1,ubuntu:1,fedora:1",
        "arch:0,debian:1,ubuntu:1,centos:1",
        "arch:0,debian:x,ubuntu:1,fedora:1",
        "arch:0,debian:1,ubuntu:1,fedora:",
    ] {
        assert!(
            std::panic::catch_unwind(|| ExpectedExits::parse(invalid, 1)).is_err(),
            "expected-exit parser must reject {invalid}"
        );
    }
}

#[test]
fn behavior_inventory_declaration_args_parse() {
    for case in behavior_cases()
        .into_iter()
        .filter(|case| case.expected_ux == UxState::Declared)
    {
        let args = std::iter::once("omg".to_string()).chain(case.args.clone());
        assert!(
            Cli::try_parse_from(args).is_ok(),
            "declaration case {} on line {} must use valid CLI arguments",
            case.id,
            case.line
        );
    }
}

#[cfg(feature = "arch")]
fn prepare_behavior_fixture(project: &TestProject) -> (String, String) {
    use std::os::unix::fs::PermissionsExt as _;

    project.create_file("Makefile", ".PHONY: smoke overlap parallel-one parallel-two\nsmoke:\n\t@printf omg-qemu-smoke-task > smoke-task.marker\n\t@echo smoke-task-ok\noverlap:\n\t@sh workspace-overlap.sh . primary\nparallel-one:\n\t@touch parallel-one.started\n\t@timeout 15 sh -c 'until test -e parallel-two.started; do sleep 0.05; done'\n\t@printf parallel-one > parallel-one.done\n\t@echo parallel-one-ok\nparallel-two:\n\t@touch parallel-two.started\n\t@timeout 15 sh -c 'until test -e parallel-one.started; do sleep 0.05; done'\n\t@printf parallel-two > parallel-two.done\n\t@echo parallel-two-ok\n");
    project.create_file(
        "workspace-overlap.sh",
        include_str!("../scripts/workspace-overlap-fixture.sh"),
    );
    project.create_file("README.md", "# CLI behavior smoke fixture\n");
    project.create_file("project/README.md", "# Nested audit fixture\n");
    project.create_file(
        "project/Makefile",
        ".PHONY: smoke overlap\nsmoke:\n\t@echo nested-smoke-task-ok\noverlap:\n\t@sh ../workspace-overlap.sh .. nested\n",
    );

    let pacman_local = project
        .pacman_root
        .path()
        .join("var/lib/pacman/local/pacman-7.0.0-1");
    std::fs::create_dir_all(&pacman_local).expect("create isolated pacman local database");
    std::fs::create_dir_all(project.pacman_root.path().join("var/lib/pacman/sync"))
        .expect("create isolated pacman sync database");
    std::fs::write(
        project
            .pacman_root
            .path()
            .join("var/lib/pacman/local/ALPM_DB_VERSION"),
        "9\n",
    )
    .expect("write isolated pacman database version");
    std::fs::write(
        pacman_local.join("desc"),
        "%NAME%\npacman\n\n%VERSION%\n7.0.0-1\n\n%DESC%\nIsolated package manager fixture\n\n%ARCH%\nx86_64\n\n%BUILDDATE%\n1700000000\n\n%INSTALLDATE%\n1700000000\n\n%PACKAGER%\nOMG Smoke <smoke@example.invalid>\n\n%SIZE%\n1048576\n\n%REASON%\n0\n\n%LICENSE%\nGPL-2.0-or-later\n\n",
    )
    .expect("write isolated pacman package metadata");

    let home = project.create_dir("home");
    std::fs::write(home.join(".bashrc"), "").expect("write isolated bashrc");
    std::fs::write(home.join(".zshrc"), "").expect("write isolated zshrc");

    let bin = project.create_dir("bin");
    for (name, body) in [
        (
            "docker",
            "#!/bin/sh\necho 'permission denied while connecting to isolated Docker fixture' >&2\nexit 1\n",
        ),
        (
            "cargo",
            "#!/bin/sh\necho 'error: no Rust toolchain is configured in the isolated fixture' >&2\nexit 1\n",
        ),
    ] {
        let path = bin.join(name);
        std::fs::write(&path, body).expect("write isolated command stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("make isolated command stub executable");
    }

    let git = |args: &[&str]| {
        let output = fixture_git_command(project.path())
            .args(args)
            .output()
            .expect("run git fixture command");
        assert!(
            output.status.success(),
            "git fixture command failed: git {}\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "--quiet", "--initial-branch=main"]);
    assert_fixture_git_identity(project.path());
    git(&["add", "README.md", "Makefile"]);
    git(&[
        "-c",
        "user.name=OMG Smoke",
        "-c",
        "user.email=smoke@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "fixture",
    ]);

    let inherited_path = std::env::var("PATH").unwrap_or_default();
    (
        home.to_string_lossy().into_owned(),
        format!("{}:{inherited_path}", bin.display()),
    )
}

#[cfg(feature = "arch")]
fn has_ansi(text: &str) -> bool {
    text.as_bytes().windows(2).any(|pair| pair == b"\x1b[")
}

fn parse_golden_path_document(text: &str) -> Option<toml::Value> {
    toml::from_str(text).ok()
}

#[test]
fn golden_path_document_parser_accepts_tables_and_refuses_malformed_input() {
    let text = "[[templates]]\nname = \"smoke\"\npackages = []\ncreated_at = 1700000000\n[templates.runtimes]\n";
    assert!(text.parse::<toml::Value>().is_err());
    let document = parse_golden_path_document(text).expect("golden document");
    assert_eq!(document["templates"].as_array().expect("array").len(), 1);
    assert_eq!(document["templates"][0]["name"].as_str(), Some("smoke"));
    assert!(parse_golden_path_document("[[templates]\nname = \"smoke\"").is_none());
    assert!(parse_golden_path_document("templates = []\ntemplates = []").is_none());
    let wrong_shape = parse_golden_path_document("templates = \"not an array\"")
        .expect("valid TOML but wrong shape");
    assert!(wrong_shape["templates"].as_array().is_none());
}

fn uses_golden_path_config(id: &str) -> bool {
    matches!(
        id,
        "team-golden-create"
            | "team-golden-list"
            | "team-golden-delete"
            | "team-golden-create-flags"
    )
}

#[test]
fn golden_path_flags_use_the_same_explicit_config_route() {
    let cases = behavior_cases();
    let mut owned_cases: Vec<&str> = cases
        .iter()
        .filter(|case| {
            case.owned_contract()
                .is_some_and(|contract| contract.starts_with("local:team-golden-"))
        })
        .map(|case| case.id.as_str())
        .collect();
    owned_cases.sort_unstable();
    assert_eq!(
        owned_cases,
        [
            "team-golden-create",
            "team-golden-create-flags",
            "team-golden-delete",
            "team-golden-list"
        ]
    );
    for case in cases {
        if case.assertions.iter().any(|assertion| {
            matches!(
                assertion,
                Assertion::GoldenPathCreated
                    | Assertion::GoldenPathListed
                    | Assertion::GoldenPathDeleted
                    | Assertion::GoldenPathFlags
            )
                || matches!(assertion, Assertion::OwnedContract(raw) if raw.starts_with("local:team-golden-"))
        }) {
            assert!(
                uses_golden_path_config(&case.id),
                "{} omitted from explicit config route",
                case.id
            );
        }
    }
    assert!(uses_golden_path_config("team-golden-create-flags"));
    assert!(!uses_golden_path_config("team-init"));
}

#[test]
#[serial]
fn enterprise_inventory_repaired_rows_run_in_private_state() {
    let golden = TestProject::for_distro("arch");
    let config = golden.path().join("golden-path-state");
    let config_text = config.to_str().expect("UTF-8 golden config");
    for args in [
        vec!["team", "golden-path", "create", "smoke"],
        vec![
            "team",
            "golden-path",
            "create",
            "flagged",
            "--node",
            "20",
            "--python",
            "3.12",
            "--packages",
            "ripgrep",
        ],
    ] {
        assert!(uses_golden_path_config(if args[3] == "smoke" {
            "team-golden-create"
        } else {
            "team-golden-create-flags"
        }));
        golden
            .run_with_env(&args, &[("OMG_CONFIG_DIR", config_text)])
            .assert_success();
    }
    let document_text = std::fs::read_to_string(config.join("golden-paths.toml"))
        .expect("persisted golden templates");
    let document = parse_golden_path_document(&document_text).expect("valid golden TOML");
    let templates = document["templates"].as_array().expect("templates array");
    assert_eq!(templates.len(), 2);
    let flagged = templates
        .iter()
        .find(|template| template["name"].as_str() == Some("flagged"))
        .expect("flagged template");
    assert_eq!(flagged["runtimes"]["node"].as_str(), Some("20"));
    assert_eq!(flagged["runtimes"]["python"].as_str(), Some("3.12"));
    assert_eq!(flagged["packages"].as_array().expect("packages").len(), 1);
    assert_eq!(flagged["packages"][0].as_str(), Some("ripgrep"));

    let audit = TestProject::for_distro("arch");
    run_audit_log_oracle("prepare", audit.path());
    let data = audit.path().join("audit-log-data");
    let output = audit.path().join("audit-log-export.json");
    let result = audit.run_with_env(
        &[
            "audit",
            "log",
            "--limit",
            "3",
            "--severity",
            "error",
            "--export",
            output.to_str().expect("UTF-8 export"),
        ],
        &[("OMG_DATA_DIR", data.to_str().expect("UTF-8 audit data"))],
    );
    result.assert_success();
    result.assert_stdout_contains("Export successful");
    run_audit_log_oracle("check", audit.path());

    let workspace = TestProject::for_distro("arch");
    workspace.create_file("Makefile", "smoke:\n\t@echo smoke-task-ok\n");
    workspace
        .run(&["workspace", "init", "smoke"])
        .assert_success();
    workspace
        .run(&["workspace", "add", ".", "--name", "fixture"])
        .assert_success();
    let before = ["omg-workspace.toml", "Makefile"]
        .map(|name| std::fs::read(workspace.path().join(name)).expect("workspace baseline"));
    let run = workspace.run_with_env(&["workspace", "run", "true"], &[("LC_ALL", "C")]);
    assert_eq!(run.exit_code, 1, "{}", run.combined_output());
    run.assert_stdout_contains("Task 'true' not found, trying 'make true'");
    run.assert_stdout_contains("'omg run true' in '.' exited with code 1");
    run.assert_stdout_contains("0 succeeded, 1 failed");
    assert!(
        run.stderr.contains("No rule to make target 'true'."),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("1 project(s) failed to run 'true'"),
        "{}",
        run.stderr
    );
    let check = workspace.run(&["workspace", "check"]);
    assert_eq!(check.exit_code, 1, "{}", check.combined_output());
    check.assert_stdout_contains("needs attention");
    assert!(
        check.stderr.contains("No omg.lock file found"),
        "{}",
        check.stderr
    );
    assert!(
        check
            .stderr
            .contains("1 project(s) need attention, 0 failed to check (of 1 total)"),
        "{}",
        check.stderr
    );
    for (name, bytes) in ["omg-workspace.toml", "Makefile"].into_iter().zip(before) {
        assert_eq!(
            std::fs::read(workspace.path().join(name)).expect("unchanged workspace"),
            bytes
        );
    }
    assert!(std::fs::symlink_metadata(workspace.path().join("omg.lock")).is_err());
}

fn run_audit_log_oracle(mode: &str, root: &std::path::Path) {
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/qemu-audit-log-oracle.py"
        ))
        .arg(mode)
        .arg(root)
        .output()
        .expect("execute private audit log oracle");
    assert!(
        output.status.success(),
        "audit log oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(feature = "arch")]
fn owned_oracle_command(
    project: &TestProject,
    environment: &[(&str, &str)],
    program: &str,
) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command
        .current_dir(project.path())
        .envs(environment.iter().copied())
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

#[cfg(feature = "arch")]
fn prepare_owned_contract(project: &TestProject, raw: &str, environment: &[(&str, &str)]) {
    use std::os::unix::fs::PermissionsExt as _;
    project.create_file(
        ".qemu-local-oracle.py",
        include_str!("../scripts/qemu-local-oracle.py"),
    );
    project.create_file(
        "runtime_advisory_fixture.py",
        include_str!("runtime_advisory_fixture.py"),
    );
    if let Some(case) = raw.strip_prefix("local:") {
        if case == "init" {
            project
                .mock_install("pacman", "7.0.0-1")
                .expect("seed explicit mock package for init capture");
            // The independent provider reads only the private fixture. A mock
            // capture must never be compared to the machine's installed packages.
            let provider = project.create_file(
                "bin/pacman",
                "#!/bin/sh\n[ \"$*\" = '-Qqe' ] || exit 97\nprintf 'pacman\\n'\n",
            );
            std::fs::set_permissions(provider, std::fs::Permissions::from_mode(0o700))
                .expect("private package query provider");
        }
        let result = owned_oracle_command(project, environment, "python3")
            .args([".qemu-local-oracle.py", "prepare", case])
            .output()
            .expect("prepare local owner fixture");
        assert!(
            result.status.success(),
            "{raw} fixture failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    } else if matches!(
        raw,
        "missing-lock-ci-refusal"
            | "missing-snapshot-refusal"
            | "invalid-runtime-refusal"
            | "missing-env-manifest-refusal"
    ) {
        project.create_file("refusal-sentinel.txt", "keep-refusal-fixture");
        let result = owned_oracle_command(project, environment, "bash")
            .args(["-eu", "-c", "sha256sum Makefile project/README.md project/Makefile refusal-sentinel.txt > .qemu-refusal-before.sha256"])
            .output().expect("capture private refusal baseline");
        assert!(
            result.status.success(),
            "refusal fixture failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[cfg(feature = "arch")]
fn check_owned_contract(
    project: &TestProject,
    environment: &[(&str, &str)],
    safety: &str,
    raw: &str,
    exit: i32,
    stdout: &str,
    stderr: &str,
) -> Result<(), String> {
    if raw == "local:team-compliance-enforce" {
        let compliance_path = project.path().join("compliance.json");
        if exit == 0 {
            return Err(
                "team-compliance-enforce exited 0 without a local evaluation engine".to_string(),
            );
        }
        if !stderr.contains(
            "Compliance enforcement requested, but no local compliance evaluation engine exists yet; refusing to report success without evaluation",
        ) {
            return Err(format!(
                "team-compliance-enforce did not explain enforcement refusal on stderr: {stderr}"
            ));
        }
        if compliance_path.symlink_metadata().is_ok() {
            return Err("team-compliance-enforce published unevaluated evidence".to_string());
        }
        return Ok(());
    }
    if raw == "local:list-available" {
        if exit != 0 {
            return Err(format!("list-available exited with {exit}: {stderr}"));
        }
        for expected in [
            "Available runtimes",
            "Specify a runtime to list remote releases",
            "omg list node --available",
            "omg list python --available",
        ] {
            if !stdout.contains(expected) {
                return Err(format!(
                    "list-available omitted '{expected}' in stdout: {stdout}"
                ));
            }
        }
        return Ok(());
    }
    project.create_file("command.stdout.log", stdout);
    project.create_file("command.stderr.log", stderr);
    let owner = include_str!("../scripts/qemu-inventory.sh")
        .split_once("# BEGIN PRODUCT OUTPUT ORACLE\n")
        .or_else(|| {
            include_str!("../scripts/qemu-inventory.sh")
                .split_once("# BEGIN PRODUCT OUTPUT ORACLE\r\n")
        })
        .expect("shipped output oracle opening marker")
        .1
        .split_once("# END PRODUCT OUTPUT ORACLE")
        .expect("shipped output oracle closing marker")
        .0
        .replace("\r\n", "\n");
    project.create_file(
        ".owned-output-oracle.sh",
        &format!("{owner}\nrowdir=$PWD\ncheck_product_output \"$@\"\n"),
    );
    let result = owned_oracle_command(project, environment, "bash")
        .args([
            "-eu",
            ".owned-output-oracle.sh",
            safety,
            raw,
            &exit.to_string(),
            "command.stdout.log",
            "command.stderr.log",
            "arch",
        ])
        .output()
        .map_err(|error| format!("failed to execute {raw} owner: {error}"))?;
    if result.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{raw} owner rejected output ({}): {}{}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        ))
    }
}

#[test]
#[serial]
#[cfg(feature = "arch")]
fn license_reports_preserve_unresolved_native_operands() {
    let project = TestProject::for_distro("arch");
    prepare_behavior_fixture(&project);
    let metadata = project
        .pacman_root
        .path()
        .join("var/lib/pacman/local/pacman-7.0.0-1/desc");
    let original = std::fs::read_to_string(&metadata).unwrap();
    let expression = "MIT AND LicenseRef-private";
    std::fs::write(&metadata, original.replace("GPL-2.0-or-later", expression)).unwrap();
    let result = project.run(&["audit", "licenses", "--format", "json"]);
    result.assert_success();
    let rows: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(
        rows,
        serde_json::json!([{
            "name": "pacman", "version": "7.0.0-1", "license": expression,
            "category": "Permissive", "unresolved_review": true
        }])
    );
    let table = project.run(&["audit", "licenses"]);
    table.assert_success();
    table.assert_stdout_contains("Unresolved license review: 1");
    table.assert_stdout_contains("[unresolved license review]");
    let csv = project.run(&["audit", "licenses", "--format", "csv"]);
    csv.assert_success();
    csv.assert_stdout_contains("pacman,7.0.0-1,MIT AND LicenseRef-private,Permissive,true");
    let enterprise = project.run(&["enterprise", "license-scan", "--export", "json"]);
    enterprise.assert_success();
    enterprise
        .assert_stdout_contains("1 unresolved assignments; 0 packages without license metadata");
    enterprise.assert_stdout_contains(
        "MIT AND LicenseRef-private: 1 assignments (100%) [unresolved license review]",
    );
    let exports = std::fs::read_dir(project.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("license-scan-")
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    assert_eq!(exports.len(), 1);
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&exports[0]).unwrap()).unwrap();
    assert_eq!(
        report["unresolved_review"],
        serde_json::json!([{"package": "pacman", "license": expression}])
    );
    assert_eq!(report["by_license"][expression], 1);
}

#[test]
#[serial]
fn legacy_security_configuration_refuses_cli_reads_and_writes_without_rewrites() {
    let project = TestProject::new();
    let config_path = project.config_dir.path().join("config.toml");
    let policy_path = project.config_dir.path().join("policy.toml");
    let config = "[security]\nallow_aur = false\n";
    std::fs::write(&config_path, config).unwrap();
    for policy in [None, Some("allow_aur = true\n")] {
        if let Some(policy) = policy {
            std::fs::write(&policy_path, policy).unwrap();
        }
        for args in [
            vec!["config", "validate"],
            vec!["config", "set", "telemetry.enabled", "false"],
            vec!["audit", "policy"],
        ] {
            let result = project.run(&args);
            result.assert_failure();
            result.assert_stderr_contains("Manually migrate");
            result.assert_stderr_contains("policy.toml");
            assert_eq!(std::fs::read_to_string(&config_path).unwrap(), config);
            if let Some(policy) = policy {
                assert_eq!(std::fs::read_to_string(&policy_path).unwrap(), policy);
            } else {
                assert!(!policy_path.exists());
            }
        }
    }
}

#[test]
#[serial]
#[cfg(feature = "arch")]
fn soc2_compliance_export_writes_private_audit_evidence() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TestProject::for_distro("arch");
    let result = project.run(&[
        "audit",
        "export",
        "--framework",
        "soc2",
        "--period",
        "2024-Q4",
        "--output",
        "audit-evidence-soc2",
    ]);
    result.assert_success();

    let directory = project.path().join("audit-evidence-soc2");
    let files = std::fs::read_dir(&directory)
        .expect("SOC 2 evidence directory")
        .collect::<Result<Vec<_>, _>>()
        .expect("SOC 2 evidence files");
    let audit_log = files
        .iter()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("audit-log-")
        })
        .expect("SOC 2 audit log evidence");
    assert!(audit_log.file_type().expect("audit log type").is_file());
    assert_eq!(
        audit_log
            .metadata()
            .expect("audit log metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "audit evidence must be private"
    );
    let contents: serde_json::Value = serde_json::from_slice(
        &std::fs::read(audit_log.path()).expect("read SOC 2 audit evidence"),
    )
    .expect("valid SOC 2 audit log JSON");
    assert!(contents.is_array());
}

#[test]
#[serial]
#[cfg(feature = "arch")]
fn native_inventory_reports_still_refuse_default_mock_receiver() {
    let project = TestProject::for_distro("arch");
    native_inventory_fixture::prepare(&project).unwrap();
    let db = native_inventory_fixture::snapshot(project.pacman_root.path()).unwrap();
    let history =
        native_inventory_fixture::snapshot(&project.data_dir.path().join("history.json")).unwrap();
    for (args, diagnostic) in [
        (
            vec!["why", "pacman"],
            "Package dependency analysis is not implemented for the mock backend",
        ),
        (
            vec!["why", "--reverse", "pacman"],
            "Package dependency analysis is not implemented for the mock backend",
        ),
        (
            vec!["size", "--limit", "3"],
            "Package size analysis is not implemented for the mock backend",
        ),
        (
            vec!["size", "--tree", "pacman"],
            "Package size analysis is not implemented for the mock backend",
        ),
        (
            vec!["blame", "pacman"],
            "Package installation history is not implemented for the mock backend",
        ),
    ] {
        let output = project.run(&args);
        assert!(!output.success, "{}", output.combined_output());
        assert_eq!(output.exit_code, 1, "{}", output.combined_output());
        assert!(
            output.stderr.contains(diagnostic),
            "{}",
            output.combined_output()
        );
        assert_eq!(
            native_inventory_fixture::snapshot(project.pacman_root.path()).unwrap(),
            db
        );
        assert_eq!(
            native_inventory_fixture::snapshot(&project.data_dir.path().join("history.json"))
                .unwrap(),
            history
        );
    }
    project.close_checked();
}

#[test]
#[serial]
#[cfg(feature = "arch")] // This inventory fixture explicitly seeds a pacman database.
fn behavior_inventory_runs_in_hermetic_state() {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Instant;

    let project = TestProject::for_distro("arch");
    let shared_paths = prepare_behavior_fixture(&project);
    // Workspace transitions share their actual prior results while missing-lock
    // probes and seeded local contracts receive separate disposable fixtures.
    let workspace_project = TestProject::for_distro("arch");
    let workspace_paths = prepare_behavior_fixture(&workspace_project);
    let team_project = TestProject::for_distro("arch");
    let team_paths = prepare_behavior_fixture(&team_project);
    let evidence_dir =
        std::env::var_os("OMG_CLI_BEHAVIOR_EVIDENCE_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &evidence_dir {
        std::fs::create_dir_all(dir).expect("create CLI behavior evidence directory");
    }

    let mut index = String::from(
        "case\tcommand\tsafety\texpected_exit\texit\tstdout_bytes\tstderr_bytes\telapsed_ms\tissues\tux_verdict\n",
    );
    let mut failures = Vec::new();
    let mut native_unavailable = 0;

    for (number, case) in behavior_cases().into_iter().enumerate() {
        // Missing-input probes must not inherit files written by earlier rows
        // such as env-capture. Keep the shared fixture for dependent cases.
        let empty_environment = (needs_isolated_fixture(&case) || case.id == "install-review")
            .then(|| TestProject::for_distro("arch"));
        let isolated_paths = empty_environment.as_ref().map(prepare_behavior_fixture);
        let workspace_case = case.id.starts_with("workspace-") && empty_environment.is_none();
        let team_case = matches!(
            case.id.as_str(),
            "team-init" | "team-push" | "team-status" | "team-pull"
        );
        let project = empty_environment.as_ref().unwrap_or(if workspace_case {
            &workspace_project
        } else if team_case {
            &team_project
        } else {
            &project
        });
        let (home, path) = isolated_paths.as_ref().unwrap_or(if workspace_case {
            &workspace_paths
        } else if team_case {
            &team_paths
        } else {
            &shared_paths
        });
        if case.id == "install-review" {
            project
                .mock_install("bash", "5.2.37-1")
                .expect("seed isolated review package inventory");
        }
        if case.id == "enterprise-audit-export-flags" {
            project
                .mock_install("pacman", "7.0.0-1")
                .expect("seed explicit enterprise export package inventory");
        }
        let root = project.path().to_string_lossy().into_owned();
        let expanded_args: Vec<String> = case
            .args
            .iter()
            .map(|arg| arg.replace("${ROOT}", &root))
            .collect();
        let command = format!("omg {}", expanded_args.join(" "));
        if !case.runs_hermetically() {
            writeln!(
                index,
                "{}\t{command}\t{}\t-\t-\t-\t-\t-\tdeclared\tdeclared",
                case.id,
                case.safety.as_str()
            )
            .expect("write CLI behavior index row");
            continue;
        }
        // Account behavior is unavailable without the license feature. Verify
        // that refusal, but never label it as a successful account operation.
        if !cfg!(feature = "license") && case.args.first().is_some_and(|arg| arg == "account") {
            let args: Vec<&str> = expanded_args.iter().map(String::as_str).collect();
            let result = project.run(&args);
            let refused = result.exit_code == 2
                && result.stdout.is_empty()
                && result.stderr.contains("unrecognized subcommand 'account'");
            let verdict = if refused {
                "unavailable-feature"
            } else {
                "fail"
            };
            if !refused {
                failures.push(format!(
                    "{}: license-disabled account was not explicitly refused",
                    case.id
                ));
            }
            writeln!(
                index,
                "{}\t{command}\t{}\t2\t{}\t{}\t{}\t-\tlicense-disabled\t{verdict}",
                case.id,
                case.safety.as_str(),
                result.exit_code,
                result.stdout.len(),
                result.stderr.len()
            )
            .expect("write unavailable feature row");
            if let Some(dir) = &evidence_dir {
                std::fs::write(dir.join(format!("{:03}-{}.txt", number + 1, case.id)),
                    format!("command: {command}\nux_verdict: {verdict}\n--- stdout ---\n{}\n--- stderr ---\n{}", result.stdout, result.stderr))
                    .expect("write unavailable feature transcript");
            }
            continue;
        }
        // The Arch expectation governs both Mock rows and the five private
        // native reports; release lanes resolve their own expectation.
        // Native offline guests have installed packages and must refuse an
        // unavailable advisory source. This fixture has an empty mock inventory,
        // so its distinct contract is a completed empty scan with exit zero.
        let expected_exit = if case.assertions.contains(&Assertion::AuditSourceFailure)
            || case.assertions.contains(&Assertion::AuditFixRefusal)
            || case.assertions.contains(&Assertion::SbomSourceFailure)
        {
            0
        } else {
            case.expected_exit
                .expect("executable rows declare an exit code")
                .exit_for(Distro::Arch)
        };
        if native_inventory_fixture::is_native_row(&case.id) && !native_arch_fixture_available() {
            let args: Vec<&str> = expanded_args.iter().map(String::as_str).collect();
            native_inventory_fixture::check_argv(&case.id, &args);
            native_unavailable += 1;
            let reason = "native Arch receiver unavailable: requires actual Arch and an ordinary UID; row not admitted";
            writeln!(
                index,
                "{}\t{command}\t{}\t{expected_exit}\tnot-run\t0\t0\t0.0\t{reason}\tunavailable",
                case.id,
                case.safety.as_str()
            )
            .expect("write unavailable native inventory row");
            eprintln!(
                "[native-inventory-unavailable] case={} expected_exit={expected_exit} exit=not-run ux_verdict=unavailable; {reason}",
                case.id
            );
            if let Some(dir) = &evidence_dir {
                std::fs::write(dir.join(format!("{:03}-{}.txt", number + 1, case.id)),
                    format!("command: {command}\nsafety: {}\nexpected_exit: {expected_exit}\nexit: not-run\nelapsed_ms: 0.0\nissues: {reason}\nux_verdict: unavailable\nnative_admission: unavailable\n--- stdout ---\n\n--- stderr ---\n",
                        case.safety.as_str())).expect("write unavailable native inventory transcript");
            }
            continue;
        }
        let args: Vec<&str> = expanded_args.iter().map(String::as_str).collect();
        if case.id == "run-all" {
            let prior_marker = project.path().join("smoke-task.marker");
            if prior_marker.exists() {
                std::fs::remove_file(prior_marker).expect("remove earlier run marker");
            }
            project.create_file(
                "package.json",
                "{\"scripts\":{\"smoke\":\"echo npm-task-ok\"}}\n",
            );
            for (name, body) in [
                (
                    "npm",
                    "#!/bin/sh\ncase $1:$2 in\n  --version:) echo 9.0.0 ;;\n  run:smoke) printf npm-smoke-task > npm-task.marker; echo npm-task-ok ;;\n  *) exit 96 ;;\nesac\n",
                ),
                ("node", "#!/bin/sh\necho v24.0.0\n"),
            ] {
                let stub = project.path().join("bin").join(name);
                std::fs::write(&stub, body).expect("write isolated task-runner stub");
                std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700))
                    .expect("make task-runner stub executable");
            }
            project.create_file(".node-version", "24.0.0\n");
            let managed_bin = project.data_dir.path().join("versions/node/24.0.0/bin");
            std::fs::create_dir_all(&managed_bin).expect("create managed task runtime fixture");
            for executable in ["node", "npm"] {
                std::fs::copy(
                    project.path().join("bin").join(executable),
                    managed_bin.join(executable),
                )
                .expect("copy owned task runtime executable");
            }
            common::seed_runtime_advisory_fixture(project, "node", "24.0.0")
                .expect("seed reviewed managed task runtime");
        }
        let privacy_case = matches!(
            case.id.as_str(),
            "privacy-opt-out" | "privacy-status" | "privacy-opt-in"
        );
        let golden_path_case = uses_golden_path_config(&case.id);
        let config_dir = project.path().join(if privacy_case {
            "privacy-state"
        } else if golden_path_case {
            "golden-path-state"
        } else if case.id == "config-path" {
            "config-path-only"
        } else {
            "config-state"
        });
        let privacy_data_dir = project.path().join("privacy-data");
        let fingerprint_data_dir = project.path().join("fingerprint-data");
        let eol_data_dir = project.path().join("eol-data");
        let owned_cache = project.data_dir.path().join("cache");
        let owned_socket = project.path().join("daemon-socket/omg.sock");
        let owned_cli = common::fixture_cli_path();
        let mut command_env = vec![
            ("HOME", home.as_str()),
            ("PATH", path.as_str()),
            ("SHELL", "/bin/bash"),
            ("NO_COLOR", "1"),
            ("TERM", "dumb"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("OMG_TEST_COMMAND_TIMEOUT_SECS", "20"),
        ];
        if case.id.starts_with("config-") || privacy_case || golden_path_case {
            command_env.push((
                "OMG_CONFIG_DIR",
                config_dir.to_str().expect("UTF-8 config path"),
            ));
        }
        if case.owned_contract().is_some() {
            command_env.retain(|(key, _)| {
                !matches!(*key, "OMG_DATA_DIR" | "OMG_CONFIG_DIR" | "OMG_CACHE_DIR")
            });
            command_env.extend([
                (
                    "OMG_DATA_DIR",
                    project
                        .data_dir
                        .path()
                        .to_str()
                        .expect("private owner data path"),
                ),
                (
                    "OMG_CONFIG_DIR",
                    project
                        .config_dir
                        .path()
                        .to_str()
                        .expect("private owner config path"),
                ),
                (
                    "OMG_CACHE_DIR",
                    owned_cache.to_str().expect("private owner cache path"),
                ),
                (
                    "OMG_SOCKET_PATH",
                    owned_socket.to_str().expect("private owner socket path"),
                ),
                ("OMG_QEMU_DISTRO", "arch"),
                (
                    "OMG_QEMU_EXECUTABLE",
                    owned_cli.to_str().expect("admitted CLI path"),
                ),
                (
                    "OMG_DISABLE_DAEMON",
                    if case.id == "metrics" { "0" } else { "1" },
                ),
            ]);
            std::fs::create_dir_all(owned_socket.parent().expect("private socket parent"))
                .expect("create private socket parent");
            std::fs::set_permissions(
                owned_socket.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            )
            .expect("private socket permissions");
            let invocation = project.path().join("bin/omg");
            if !invocation.exists() {
                std::os::unix::fs::symlink(&owned_cli, invocation)
                    .expect("private fixture CLI invocation");
            }
            if case.id == "metrics" {
                // Test mode deliberately disables daemon access before looking
                // at the socket. This read-only row must reach its own absent
                // private socket, without selecting mock or host daemon state.
                command_env.push(("OMG_TEST_MODE", "0"));
            }
        }
        let license_policy_dir = project.path().join("license-policy-state");
        if case.assertions.contains(&Assertion::LicenseAuditMitJson) {
            std::fs::create_dir_all(&license_policy_dir)
                .expect("create isolated license policy directory");
            std::fs::write(
                license_policy_dir.join("policy.toml"),
                "allowed_licenses = [\"LicenseRef-QemuNoInstalledLicense\"]\n",
            )
            .expect("seed license policy that rejects the installed pacman fixture");
            command_env.push((
                "OMG_CONFIG_DIR",
                license_policy_dir
                    .to_str()
                    .expect("UTF-8 license policy path"),
            ));
        }
        if privacy_case {
            command_env.push((
                "OMG_DATA_DIR",
                privacy_data_dir.to_str().expect("UTF-8 privacy data path"),
            ));
        }
        if case.id == "snapshot-create" {
            command_env.push((
                "OMG_DATA_DIR",
                fingerprint_data_dir
                    .to_str()
                    .expect("UTF-8 fingerprint data path"),
            ));
        }
        if case.id == "audit-eol" {
            command_env.push((
                "OMG_DATA_DIR",
                eol_data_dir.to_str().expect("UTF-8 EOL data path"),
            ));
            command_env.push(("OMG_DISABLE_DAEMON", "1"));
            command_env.push(("OMG_TEST_MODE", "0"));
            for (runtime, version) in [("node", "16.20.2"), ("python", "3.12.14")] {
                let runtime_dir = eol_data_dir.join("versions").join(runtime);
                std::fs::create_dir_all(runtime_dir.join(version))
                    .expect("create private EOL runtime version");
                std::fs::write(
                    runtime_dir.join(version).join(".omg-install-complete"),
                    format!("{version}\n"),
                )
                .expect("mark the EOL runtime complete");
                std::os::unix::fs::symlink(version, runtime_dir.join("current"))
                    .expect("point private EOL runtime at version");
            }
        }
        if case.id == "privacy-opt-out" {
            std::fs::create_dir_all(&privacy_data_dir).expect("create privacy data directory");
            std::fs::write(privacy_data_dir.join("telemetry_queue.json"), b"queued")
                .expect("seed queued telemetry");
        }
        if case.id == "audit-secrets" {
            project.create_file(
                "project/config.txt",
                &format!("password={}{}\n", "qemuSecret", "7429"),
            );
            project.create_file(
                "outside.txt",
                &format!("password={}{}\n", "outsideSecret", "9031"),
            );
        } else if case.id == "audit-secrets-critical" {
            project.create_file(
                "project/critical/key.pem",
                &format!("{}{}\n", "-----BEGIN ", "PRIVATE KEY-----"),
            );
        }
        let remove_data_dir = matches!(case.id.as_str(), "remove" | "remove-flags")
            .then(|| project.path().join("remove-state"));
        if let Some(path) = &remove_data_dir {
            let mock = omg_lib::package_managers::mock::MockPackageManager::new_in("arch", path);
            let (package, version) = if case.id == "remove" {
                ("jq", "1.8.1-3")
            } else {
                ("bash", "5.3.20-1")
            };
            mock.set_installed_version(package, version)
                .expect("seed isolated removal package");
            command_env.push(("OMG_DATA_DIR", path.to_str().expect("UTF-8 mock path")));
        }
        let container_capture = matches!(
            case.id.as_str(),
            "container-run-detached-argv" | "container-shell-argv" | "container-build-argv"
        )
        .then(|| {
            let capture = project.create_dir(&format!("container-engine-capture-{}", case.id));
            let podman = project.path().join("bin/podman");
            std::fs::write(
                &podman,
                include_str!("../scripts/qemu-container-fake-engine.sh"),
            )
            .expect("write isolated container engine stub");
            std::fs::set_permissions(&podman, std::fs::Permissions::from_mode(0o700))
                .expect("make isolated container engine stub executable");
            capture
        });
        if case.id == "container-build-argv" {
            project.create_file("Dockerfile", "FROM scratch\n");
        }
        if case.id == "container-init" {
            for name in [
                ".dockerignore",
                "Dockerfile.omg.dockerignore",
                ".containerignore",
            ] {
                project.create_file(name, "!.env\n!secrets.key\n");
            }
        }
        if let Some(capture) = &container_capture {
            command_env.push((
                "OMG_QEMU_ENGINE_CAPTURE",
                capture.to_str().expect("UTF-8 container capture path"),
            ));
        }
        if let Some(raw) = case.owned_contract() {
            prepare_owned_contract(project, raw, &command_env);
        }
        let workspace_before = case
            .assertions
            .iter()
            .any(|assertion| {
                matches!(
                    assertion,
                    Assertion::WorkspaceMissingTask | Assertion::WorkspaceMissingLock
                )
            })
            .then(|| {
                assert!(!project.path().join("omg.lock").exists());
                ["omg-workspace.toml", "Makefile"].map(|name| {
                    std::fs::read(project.path().join(name))
                        .expect("read workspace failure baseline")
                })
            });
        let audit_data = project.path().join("audit-log-data");
        if case.assertions.contains(&Assertion::AuditLogFilteredExport) {
            run_audit_log_oracle("prepare", project.path());
            command_env.push((
                "OMG_DATA_DIR",
                audit_data.to_str().expect("UTF-8 audit fixture path"),
            ));
        }
        let native_project = native_inventory_fixture::is_native_row(&case.id).then(|| {
            native_inventory_fixture::check_argv(&case.id, &args);
            let native = TestProject::for_distro("arch");
            native_inventory_fixture::prepare(&native).expect("prepare private native inventory");
            native
        });
        let native_before = native_project.as_ref().map(|native| {
            let db = native_inventory_fixture::snapshot(native.pacman_root.path()).unwrap();
            let history =
                native_inventory_fixture::snapshot(&native.data_dir.path().join("history.json"))
                    .unwrap();
            native_inventory_fixture::check_alpm(native).expect("literal independent ALPM oracle");
            assert_eq!(
                native_inventory_fixture::snapshot(native.pacman_root.path()).unwrap(),
                db
            );
            (db, history)
        });
        let digest_before = case
            .assertions
            .contains(&Assertion::ContainerInstallerDigestRefusal)
            .then(|| native_inventory_fixture::scaffold_state(project.path()).unwrap());
        let started = Instant::now();
        let result = if let Some(native) = &native_project {
            native.run_native_arch_inventory_report(&args)
        } else {
            project.run_with_env(&args, &command_env)
        };
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let mut issues = Vec::new();
        if let Some(native) = native_project {
            let (db_before, history_before) = native_before.unwrap();
            if native_inventory_fixture::snapshot(native.pacman_root.path()).unwrap() != db_before {
                issues.push(
                    "native inventory changed private database/cache content or metadata".into(),
                );
            }
            if native_inventory_fixture::snapshot(&native.data_dir.path().join("history.json"))
                .unwrap()
                != history_before
            {
                issues.push("native inventory changed private history content or metadata".into());
            }
            native_inventory_fixture::check_output(&case.id, &result, &mut issues);
            native.close_checked();
        }
        if result.exit_code != expected_exit {
            issues.push(format!(
                "expected exit {expected_exit}, got {}",
                result.exit_code
            ));
        }
        if has_ansi(&result.stdout) || has_ansi(&result.stderr) {
            issues.push("ANSI escape sequence in redirected output".to_string());
        }
        let combined = result.combined_output();
        if combined.contains("panicked at") || combined.contains("thread 'main' panicked") {
            issues.push("Rust panic report".to_string());
        }
        if case.safety == Safety::HelpBoundary && !result.stdout.contains("Usage:") {
            issues.push("help boundary did not render Usage".to_string());
        }
        if expected_exit != 0 && result.stderr.trim().is_empty() {
            issues.push("failure did not explain itself on stderr".to_string());
        }
        if case.id == "new" {
            let scaffold = project.path().join("smoke-app");
            let cargo = std::fs::read_to_string(scaffold.join("Cargo.toml"))
                .ok()
                .and_then(|manifest| toml::from_str::<toml::Value>(&manifest).ok());
            if !cargo.is_some_and(|manifest| {
                manifest
                    .get("package")
                    .and_then(|package| package.get("name"))
                    .and_then(toml::Value::as_str)
                    == Some("smoke-app")
            }) || !scaffold.join("src/main.rs").is_file()
                || !scaffold.join(".git").is_dir()
            {
                issues.push("new did not write the Rust starter and Git repository".to_string());
            }
        }
        let audit_success = match case.id.as_str() {
            "audit" | "audit-scan" | "audit-scan-fail-on-findings-offline" => {
                Some("No vulnerabilities found in assessed packages.")
            }
            "audit-fix" | "audit-fix-flags" => {
                Some("No vulnerabilities found in assessed packages!")
            }
            _ => None,
        };
        if let Some(expected) = audit_success
            && !result.stdout.contains(expected)
        {
            issues.push("empty-inventory audit did not report its completed scan".to_string());
        }
        let config_file = config_dir.join("config.toml");
        let config_value_is = |file: &std::path::Path, expected: &str| {
            file.symlink_metadata()
                .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                && std::fs::read_to_string(file).is_ok_and(|contents| {
                    let assignments: Vec<_> = contents
                        .lines()
                        .filter(|line| {
                            line.trim_start()
                                .strip_prefix("telemetry_enabled")
                                .is_some_and(|rest| rest.trim_start().starts_with('='))
                        })
                        .collect();
                    assignments.len() == 1
                        && assignments[0] == format!("telemetry_enabled = {expected}")
                })
        };
        for assertion in &case.assertions {
            match assertion {
                Assertion::OwnedContract(raw) => {
                    if let Err(reason) = check_owned_contract(project, &command_env, case.safety.as_str(), raw,
                        result.exit_code, &result.stdout, &result.stderr) {
                        issues.push(reason);
                    }
                }
                Assertion::AuditLogFilteredExport => {
                    run_audit_log_oracle("check", project.path());
                    if !result.stdout.lines().any(|line| line == "✓ Export successful") {
                        issues.push("audit log export omitted its success receipt".to_string());
                    }
                }
                Assertion::WorkspaceMissingTask | Assertion::WorkspaceMissingLock => {
                    let unchanged = workspace_before.as_ref().is_some_and(|before| {
                        ["omg-workspace.toml", "Makefile"].into_iter().zip(before).all(|(name, bytes)| {
                            std::fs::read(project.path().join(name)).is_ok_and(|after| after == *bytes)
                        })
                    }) && std::fs::symlink_metadata(project.path().join("omg.lock")).is_err();
                    let precise = if matches!(assertion, Assertion::WorkspaceMissingTask) {
                        result.stdout.contains("→ Task 'true' not found, trying 'make true'...")
                            && result.stdout.contains("  ✗ 'omg run true' in '.' exited with code 1")
                            && result.stdout.lines().any(|line| line == "⚠ 0 succeeded, 1 failed")
                            && result.stderr.lines().any(|line| line == "Error: 1 project(s) failed to run 'true'")
                            && result.stderr.contains("No rule to make target 'true'.")
                    } else {
                        result.stdout.lines().any(|line| line == "  ⚠ needs attention")
                            && result.stderr.lines().any(|line| line == "Error: No omg.lock file found")
                            && result.stderr.lines().any(|line| line == "Error: 1 project(s) need attention, 0 failed to check (of 1 total)")
                    };
                    if !unchanged || !precise {
                        issues.push("negative workspace row did not prove its intended failure and unchanged fixture".to_string());
                    }
                }
                Assertion::GoldenPathFlags => {
                    let stored = std::fs::read_to_string(config_dir.join("golden-paths.toml"))
                        .ok()
                        .and_then(|body| parse_golden_path_document(&body));
                    let flagged = stored.as_ref().and_then(|document| document.get("templates"))
                        .and_then(toml::Value::as_array)
                        .and_then(|templates| templates.iter().find(|template| {
                            template.get("name").and_then(toml::Value::as_str) == Some("flagged")
                        }));
                    let state_ok = flagged.is_some_and(|template| {
                        template.get("runtimes").and_then(toml::Value::as_table)
                            .is_some_and(|runtimes| {
                                runtimes.len() == 2
                                    && runtimes.get("node").and_then(toml::Value::as_str) == Some("20")
                                    && runtimes.get("python").and_then(toml::Value::as_str) == Some("3.12")
                            })
                            && template.get("packages").and_then(toml::Value::as_array)
                                .is_some_and(|packages| packages.len() == 1 && packages[0].as_str() == Some("ripgrep"))
                    });
                    if !state_ok || !result.stdout.contains("Golden path 'flagged' created!") {
                        issues.push("golden path flags were not persisted".to_string());
                    }
                }
                Assertion::GoldenPathCreated
                | Assertion::GoldenPathListed
                | Assertion::GoldenPathDeleted => {
                    let stored = std::fs::read_to_string(config_dir.join("golden-paths.toml"))
                        .ok()
                        .and_then(|text| parse_golden_path_document(&text));
                    let templates = stored
                        .as_ref()
                        .and_then(|value| value.get("templates"))
                        .and_then(toml::Value::as_array);
                    let shape_ok = stored
                        .as_ref()
                        .and_then(toml::Value::as_table)
                        .is_some_and(|document| {
                            document.len() == 1 && document.contains_key("templates")
                        });
                    let state_ok = match assertion {
                        Assertion::GoldenPathDeleted => {
                            shape_ok && templates.is_some_and(Vec::is_empty)
                        }
                        _ => {
                            shape_ok
                                && templates.is_some_and(|items| {
                                    items.len() == 1
                                        && items[0].as_table().is_some_and(|item| {
                                            item.len() == 4
                                                && item.get("name").and_then(toml::Value::as_str)
                                                    == Some("smoke")
                                                && item
                                                    .get("runtimes")
                                                    .and_then(toml::Value::as_table)
                                                    .is_some_and(toml::map::Map::is_empty)
                                                && item
                                                    .get("packages")
                                                    .and_then(toml::Value::as_array)
                                                    .is_some_and(Vec::is_empty)
                                                && item
                                                    .get("created_at")
                                                    .and_then(toml::Value::as_integer)
                                                    .is_some_and(|timestamp| timestamp > 0)
                                        })
                                })
                        }
                    };
                    let output_ok = match assertion {
                        Assertion::GoldenPathCreated => {
                            result.stdout.matches("Golden path 'smoke' created!").count() == 1
                        }
                        Assertion::GoldenPathListed => {
                            result.stdout.matches("1 custom template(s)").count() == 1
                                && result
                                    .stdout
                                    .matches("smoke - runtimes: [], packages: 0")
                                    .count()
                                    == 1
                        }
                        Assertion::GoldenPathDeleted => {
                            result.stdout.matches("Deleted template 'smoke'").count() == 1
                                && !result.stdout.contains("Template 'smoke' not found")
                        }
                        _ => unreachable!(),
                    };
                    if !state_ok || !output_ok {
                        issues.push(format!(
                            "golden path {assertion:?} lacks the expected private state or output"
                        ));
                    }
                }
                Assertion::TaskExecuted => {
                    if !std::fs::read_to_string(project.path().join("smoke-task.marker"))
                        .is_ok_and(|contents| contents == "omg-qemu-smoke-task")
                        || !result.stdout.lines().any(|line| line == "smoke-task-ok")
                    {
                        issues.push("run did not execute its Make task".to_string());
                    }
                }
                Assertion::ParallelTasksExecuted => {
                    if [("parallel-one.done", "parallel-one"),
                        ("parallel-two.done", "parallel-two")]
                        .iter().any(|(file, expected)|
                            !std::fs::read_to_string(project.path().join(file))
                                .is_ok_and(|contents| contents == *expected))
                        || !result.stdout.lines().any(|line| line == "parallel-one-ok")
                        || !result.stdout.lines().any(|line| line == "parallel-two-ok")
                    {
                        issues.push("parallel tasks did not overlap and finish".to_string());
                    }
                }
                Assertion::AllTasksExecuted => {
                    if !std::fs::read_to_string(project.path().join("smoke-task.marker"))
                        .is_ok_and(|contents| contents == "omg-qemu-smoke-task")
                        || !std::fs::read_to_string(project.path().join("npm-task.marker"))
                            .is_ok_and(|contents| contents == "npm-smoke-task")
                        || !result.stdout.lines().any(|line| line == "smoke-task-ok")
                        || !result.stdout.lines().any(|line| line == "npm-task-ok")
                    {
                        issues.push("run --all missed a Make or npm task".to_string());
                    }
                }
                Assertion::ManPagesGenerated => {
                    use std::collections::BTreeSet;

                    fn collect_pages(command: &clap::Command, prefix: &str, pages: &mut BTreeSet<String>) {
                        for subcommand in command.get_subcommands().filter(|cmd| !cmd.is_hide_set()) {
                            let name = format!("{prefix}-{}", subcommand.get_name());
                            pages.insert(format!("{name}.1"));
                            collect_pages(subcommand, &name, pages);
                        }
                    }

                    let man_dir = project.path().join("man");
                    let pages = std::fs::read_dir(&man_dir)
                        .ok()
                        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>().ok());
                    let command = Cli::command();
                    let mut expected_pages = BTreeSet::from(["omg.1".to_string()]);
                    collect_pages(&command, "omg", &mut expected_pages);
                    let manifest_pages = include_str!("man_page_inventory.txt")
                        .lines()
                        .filter(|name| cfg!(feature = "license") || !name.starts_with("omg-account"))
                        .map(str::to_string)
                        .collect::<BTreeSet<_>>();
                    if expected_pages != manifest_pages {
                        issues.push("man page inventory differs from the Clap command tree".to_string());
                    }
                    let actual_pages = pages.as_ref().map(|entries| {
                        entries
                            .iter()
                            .map(|entry| entry.file_name().to_string_lossy().into_owned())
                            .collect::<BTreeSet<_>>()
                    });
                    let only_real_pages = man_dir
                        .symlink_metadata()
                        .is_ok_and(|metadata| metadata.file_type().is_dir())
                        && pages.as_ref().is_some_and(|entries| {
                            entries.len() == expected_pages.len()
                                && entries.iter().all(|entry| {
                                    entry.file_type().is_ok_and(|kind| kind.is_file())
                                        && entry.file_name().to_str().is_some_and(|name| {
                                            name.starts_with("omg") && name.ends_with(".1")
                                        })
                                })
                        })
                        && actual_pages.as_ref() == Some(&expected_pages);
                    let has_sections = expected_pages.iter().all(|name| {
                        std::fs::read_to_string(man_dir.join(name)).is_ok_and(|page| {
                            page.lines().any(|line| {
                                line.starts_with(".TH ")
                                    && (name != "omg.1"
                                        || line.to_ascii_lowercase().contains("omg"))
                            })
                                && ["NAME", "SYNOPSIS"].iter().all(|section| {
                                    page.lines().any(|line| {
                                        line.strip_prefix(".SH ")
                                            .is_some_and(|title| title.trim_matches('"') == *section)
                                    })
                                })
                        })
                    });
                    let announced = result
                        .stdout
                        .lines()
                        .filter_map(|line| {
                            line.split_once("Generated ")?
                                .1
                                .strip_suffix(" man pages")?
                                .parse::<usize>()
                                .ok()
                        })
                        .collect::<Vec<_>>();
                    if !only_real_pages || !has_sections
                        || announced != vec![pages.as_ref().map_or(0, Vec::len)]
                    {
                        issues.push("generate-man did not create and count real man pages".to_string());
                    }
                }
                Assertion::AuditExportAbsoluteRefusal => {
                    let no_artifacts = ["audit-evidence", "audit-evidence-flags", "enterprise-evidence"]
                        .iter()
                        .all(|name| {
                            project.path().join(name).symlink_metadata().is_err_and(|error| {
                                error.kind() == std::io::ErrorKind::NotFound
                            })
                        });
                    if !result.stderr.contains("Absolute paths not allowed")
                        || result.stdout.contains("Audit evidence exported")
                        || result.stdout.contains("Evidence exported to")
                        || !no_artifacts
                    {
                        issues.push("absolute-path audit export did not refuse before writing".to_string());
                    }
                }
                Assertion::EnterpriseAuditExportEvidence => {
                    use std::collections::BTreeSet;

                    let directory = project.path().join("enterprise-evidence-flags");
                    let expected = BTreeSet::from([
                        "limitations.json", "change-log.json", "policy-enforcement.json",
                        "installed-packages.csv", "sbom-inventory.json",
                    ]);
                    let files = std::fs::read_dir(&directory)
                        .ok()
                        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>().ok());
                    let actual = files.as_ref().map(|entries| {
                        entries.iter().map(|entry| entry.file_name().to_string_lossy().into_owned())
                            .collect::<BTreeSet<_>>()
                    });
                    let private_files = files.as_ref().is_some_and(|entries| {
                        entries.len() == expected.len() && entries.iter().all(|entry| {
                            entry.metadata().is_ok_and(|metadata| {
                                metadata.is_file()
                                    && metadata.permissions().mode().trailing_zeros() >= 6
                            }) && entry.file_type().is_ok_and(|kind| kind.is_file())
                        })
                    });
                    let json = |name| {
                        std::fs::read_to_string(directory.join(name)).ok()
                            .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
                    };
                    let contents = json("limitations.json").is_some_and(|value| {
                        value["unavailable_evidence"].as_array().is_some_and(|items| {
                            items.iter().any(|item| item["artifact"] == "access-control-matrix")
                        })
                    }) && json("change-log.json").is_some_and(|value| value.is_array())
                        && json("policy-enforcement.json").is_some_and(|value| value.is_object())
                        && json("sbom-inventory.json").is_some_and(|value| {
                            value["bomFormat"] == "CycloneDX"
                                && value["components"].as_array().is_some_and(|items| {
                                    items.len() == 1 && items[0]["name"] == "pacman"
                                        && items[0]["version"] == "7.0.0-1"
                                })
                        })
                        && csv::Reader::from_path(directory.join("installed-packages.csv"))
                            .ok().is_some_and(|mut reader| {
                                reader.headers().is_ok_and(|headers| {
                                    headers.iter().collect::<Vec<_>>()
                                        == ["package", "version", "description"]
                                }) && reader.records().collect::<Result<Vec<_>, _>>()
                                    .is_ok_and(|records| records.len() == 1
                                        && records[0].get(0) == Some("pacman")
                                        && records[0].get(1) == Some("7.0.0-1"))
                            });
                    if actual.as_ref().map(|files| files.iter().map(String::as_str).collect::<BTreeSet<_>>())
                        != Some(expected) || !private_files || !contents
                        || !result.stdout.contains("Audit evidence exported")
                        || !result.stdout.contains("iso27001")
                        || !result.stdout.contains("2025-Q1")
                    {
                        issues.push("enterprise audit export omitted private evidence files".to_string());
                    }
                }
                Assertion::TeamComplianceNoReport => {
                    let path = project.path().join("compliance.json");
                    if !path.symlink_metadata().is_err_and(|error| {
                        error.kind() == std::io::ErrorKind::NotFound
                    }) || !result.stderr.contains(&format!(
                        "No compliance data is available to export to '{}'",
                        path.display()
                    )) || !result.stderr.contains("compliance evidence requires an evaluated report")
                    {
                        issues.push("team compliance export fabricated an unevaluated report".to_string());
                    }
                }
                Assertion::PrivacyOptedOut => {
                    if !config_value_is(&config_file, "false")
                        || !privacy_data_dir
                            .join("telemetry_queue.json")
                            .symlink_metadata()
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                        || !result.stdout.contains("Telemetry disabled locally")
                    {
                        issues.push(
                            "privacy opt-out did not persist disabled and purge queue".to_string(),
                        );
                    }
                }
                Assertion::PrivacyStatusDisabled => {
                    if !config_value_is(&config_file, "false")
                        || !result
                            .stdout
                            .lines()
                            .any(|line| line.trim() == "Telemetry: Disabled")
                    {
                        issues
                            .push("privacy status did not reflect disabled telemetry".to_string());
                    }
                }
                Assertion::PrivacyOptedIn => {
                    if !config_value_is(&config_file, "true")
                        || !result.stdout.contains("Telemetry enabled locally")
                    {
                        issues.push("privacy opt-in did not persist enabled telemetry".to_string());
                    }
                }
                Assertion::ConfigSetPersisted => {
                    if !config_value_is(&config_file, "true")
                        || !result.stdout.contains("Set telemetry.enabled = true")
                    {
                        issues.push("config set did not persist true".to_string());
                    }
                }
                Assertion::ConfigGetPersisted => {
                    if !config_value_is(&config_file, "true")
                        || result.stdout.trim_end_matches('\n') != "true"
                    {
                        issues.push("config get disagrees with persisted true".to_string());
                    }
                }
                Assertion::ConfigListPersisted => {
                    if !config_value_is(&config_file, "true")
                        || !result
                            .stdout
                            .lines()
                            .any(|line| line.trim() == "telemetry.enabled = true")
                    {
                        issues.push("config list omits persisted telemetry value".to_string());
                    }
                }
                Assertion::ConfigValidatePersisted => {
                    if !config_value_is(&config_file, "true")
                        || !result.stdout.contains("Configuration is valid!")
                    {
                        issues.push("config validate did not check persisted config".to_string());
                    }
                }
                Assertion::ConfigPathIsolated => {
                    if result.stdout.trim_end_matches('\n') != config_file.to_string_lossy()
                        || !config_file
                            .symlink_metadata()
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    {
                        issues.push("config path did not name isolated config file".to_string());
                    }
                }
                Assertion::ConfigResetDefaults => {
                    if !config_value_is(&config_file, "false")
                        || !config_value_is(&config_file.with_extension("toml.backup"), "true")
                        || !result.stdout.contains("Configuration reset to defaults")
                    {
                        issues.push("config reset did not restore defaults and backup".to_string());
                    }
                }
                Assertion::SbomSourceFailure => {
                    let report = std::fs::read_to_string(project.path().join("sbom.json"))
                        .ok()
                        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                    if !report.is_some_and(|report| {
                        report["bomFormat"] == "CycloneDX"
                            && report["components"].as_array().is_some_and(Vec::is_empty)
                            && report
                                .get("vulnerabilities")
                                .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
                    }) {
                        issues.push(
                            "empty-inventory SBOM was not a valid empty CycloneDX report".into(),
                        );
                    }
                }
                Assertion::SbomInventoryOnly => {
                    let report = std::fs::read_to_string(project.path().join("sbom.json"))
                        .ok()
                        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                    let marked = report.as_ref().is_some_and(|report| {
                        report["bomFormat"] == "CycloneDX"
                            && report["components"].as_array().is_some()
                            && report
                                .get("vulnerabilities")
                                .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
                            && report["metadata"]["component"]["properties"]
                                .as_array()
                                .is_some_and(|properties| {
                                    properties.iter().any(|property| {
                                        property["name"] == "omg:advisory-scan"
                                            && property["value"] == "not-performed"
                                    })
                                })
                    });
                    if !marked || !result.stdout.contains("advisory matching was skipped") {
                        issues.push(
                            "inventory-only SBOM did not label skipped advisory matching"
                                .to_string(),
                        );
                    }
                }
                Assertion::AuditSourceFailure | Assertion::AuditFixRefusal => {
                    assert!(
                        audit_success.is_some(),
                        "audit assertion requires an explicit empty-inventory oracle"
                    );
                }
                Assertion::AuditSecretScoped => {
                    if !result.stdout.contains("⚠ Found 1 potential secrets:")
                        || !result.stdout.contains("  ● 1 MEDIUM")
                        || !result.stdout.contains("  [MEDIUM] Password in project/config.txt:1")
                        || !result.stdout.contains("      pass**********...7429")
                        || result.stdout.contains("No secrets detected")
                        || result.stdout.contains("outside.txt")
                        || result.stdout.contains("outsideSecret9031")
                        || result.stdout.contains("qemuSecret7429")
                        || result.stderr.contains("qemuSecret7429")
                        || result.stdout.matches("  [MEDIUM] Password in ").count() != 1
                    {
                        issues.push("scoped secret scan did not report one redacted medium finding".to_string());
                    }
                }
                Assertion::AuditSecretCritical => {
                    let raw_marker = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
                    if !result.stdout.contains("⚠ Found 1 potential secrets:")
                        || !result.stdout.contains("  ● 1 CRITICAL")
                        || !result.stdout.contains("  [CRITICAL] Private Key in project/critical/key.pem:1")
                        || !result.stdout.contains("      ----**********...----")
                        || result.stdout.contains(&raw_marker)
                        || result.stderr.contains(&raw_marker)
                        || result.stdout.matches("  [CRITICAL] Private Key in ").count() != 1
                        || !result.stderr.contains("Secret scan failed: 1 critical secret finding(s) require remediation")
                    {
                        issues.push("critical secret scan did not fail and redact the key fixture".to_string());
                    }
                }
                Assertion::AuditEolState => {
                    if !result.stdout.contains("  ✗ node v16.20.2 - EOL (EOL: 2023-09-11)")
                        || !result.stdout.contains("  ✓ python v3.12.14 - Active (EOL: 2028-10-31)")
                        || !result.stdout.lines().any(|line| line == "⚠ 1 runtime(s) need attention. Consider upgrading to supported versions.")
                        || result.stdout.contains("All runtimes are within support period")
                        || result.stdout.matches("node v16.20.2").count() != 1
                        || result.stdout.matches("python v3.12.14").count() != 1
                    {
                        issues.push("audit EOL did not classify both private runtimes and count one issue".to_string());
                    }
                }
                Assertion::HooksInstalled | Assertion::HooksAbsent => {
                    use std::os::unix::fs::PermissionsExt as _;
                    for (name, label) in [
                        ("pre-commit", "Pre-commit"),
                        ("post-checkout", "Post-checkout"),
                        ("post-merge", "Post-merge"),
                    ] {
                        let path = project.path().join(".git/hooks").join(name);
                        let valid = if matches!(assertion, Assertion::HooksAbsent) {
                            path.symlink_metadata()
                                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                        } else {
                            let marker = format!("# OMG {label} Hook");
                            path.symlink_metadata().is_ok_and(|metadata| {
                                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                            }) && std::fs::read_to_string(&path)
                                .is_ok_and(|text| text.lines().any(|line| line == marker))
                                && std::process::Command::new("sh")
                                    .arg("-n")
                                    .arg(&path)
                                    .output()
                                    .is_ok_and(|output| output.status.success())
                        };
                        if !valid {
                            issues.push(format!("hook {name} did not satisfy {assertion:?}"));
                        }
                    }
                }
                Assertion::WorkspaceFilteredOutput | Assertion::WorkspaceAllOutput => {
                    let primary = result
                        .stdout
                        .lines()
                        .filter(|line| *line == "smoke-task-ok")
                        .count();
                    let nested = result
                        .stdout
                        .lines()
                        .filter(|line| *line == "nested-smoke-task-ok")
                        .count();
                    let expected_nested =
                        usize::from(matches!(assertion, Assertion::WorkspaceAllOutput));
                    if primary != 1 || nested != expected_nested {
                        issues.push(format!("workspace task counts primary={primary} nested={nested}; expected primary=1 nested={expected_nested}"));
                    }
                }
                Assertion::PackageDryRunInstall
                | Assertion::PackageDryRunRemove
                | Assertion::PackageDryRunRecursive => {
                    let install = matches!(assertion, Assertion::PackageDryRunInstall);
                    let preview = if install {
                        "  | Install Preview"
                    } else {
                        "  | Remove Preview"
                    };
                    let no_changes = if install {
                        "  ℹ • No changes will be made (dry run)"
                    } else {
                        "  ℹ No changes made (dry run)"
                    };
                    let package_line = if install {
                        "│ pacman  ┆"
                    } else if matches!(assertion, Assertion::PackageDryRunRecursive) {
                        "    ✗ bash "
                    } else {
                        "    ✗ jq "
                    };
                    if !result.stdout.lines().any(|line| line == preview)
                        || !result.stdout.lines().any(|line| line == "    dry run")
                        || !result.stdout.contains(package_line)
                        || !result.stdout.lines().any(|line| line == no_changes)
                        || (matches!(assertion, Assertion::PackageDryRunRecursive)
                            && !result
                                .stdout
                                .contains("Additional unneeded dependencies would also be removed"))
                    {
                        issues.push(format!("{} did not prove a target-specific dry-run preview", case.id));
                    }
                }
                Assertion::CiGithubWorkflow | Assertion::CiGithubWorkflowAdvanced => {
                    let path = project.path().join(".github/workflows/ci.yml");
                    let regular = path.symlink_metadata().is_ok_and(|metadata| {
                        metadata.is_file() && !metadata.file_type().is_symlink()
                    });
                    let contents = std::fs::read_to_string(&path).unwrap_or_default();
                    let lines: Vec<_> = contents.lines().collect();
                    let has_line = |expected: &str| lines.contains(&expected);
                    let advanced = matches!(assertion, Assertion::CiGithubWorkflowAdvanced);
                    let common = [
                        "name: CI",
                        "on: [push, pull_request]",
                        "  contents: read",
                        "  build-and-test:",
                        "        run: omg run build",
                        "        run: omg run test",
                    ];
                    let advanced_lines = ["          cargo audit", "          name: rust-dependencies-sbom"];
                    if !regular
                        || !common.iter().all(|line| has_line(line))
                        || !lines
                            .iter()
                            .any(|line| line.starts_with("          OMG_VERSION=v"))
                        || has_line("  security:") != advanced
                        || (advanced
                            && (!advanced_lines.iter().all(|line| has_line(line))
                                || !lines
                                    .iter()
                                    .any(|line| line.starts_with("          cargo cyclonedx "))))
                    {
                        issues.push("ci init did not generate the expected GitHub workflow".to_string());
                    }
                }
                Assertion::JsonStdout => {
                    if serde_json::from_str::<serde_json::Value>(&result.stdout).is_err() {
                        issues.push("JSON output did not parse".to_string());
                    }
                }
                Assertion::LicenseAuditJson => {
                    let expected = serde_json::json!([{
                        "name": "pacman",
                        "version": "7.0.0-1",
                        "license": "GPL-2.0-or-later",
                        "category": "Copyleft",
                        "unresolved_review": false
                    }]);
                    if serde_json::from_str::<serde_json::Value>(&result.stdout).ok()
                        != Some(expected)
                    {
                        issues.push("license JSON did not match the isolated installed pacman package".to_string());
                    }
                }
                Assertion::LicenseAuditMitJson => {
                    if serde_json::from_str::<serde_json::Value>(&result.stdout).ok()
                        != Some(serde_json::json!([]))
                        || !result.stderr.contains("License policy check found 1 violation(s)")
                    {
                        issues.push("MIT display filter concealed a full-inventory license violation or returned an unexpected package".to_string());
                    }
                }
                Assertion::LicenseAuditCsv => {
                    let path = project.path().join("licenses-export.csv");
                    let expected = "Package,Version,License,Category,UnresolvedReview\npacman,7.0.0-1,GPL-2.0-or-later,Copyleft,false\n";
                    let actual = std::fs::read_to_string(path)
                        .ok()
                        .map(|content| content.replace("\r\n", "\n"));
                    if actual.as_deref() != Some(expected) {
                        issues.push("license CSV export did not match the isolated installed pacman package".to_string());
                    }
                }
                Assertion::LicenseEnterpriseText => {
                    for expected in [
                        "License Compliance Scan",
                        "1 total packages",
                        "GPL-2.0-or-later: 1 assignments (100%)",
                        "pacman - Copyleft license requires legal review",
                        "0 unresolved assignments; 0 packages without license metadata",
                    ] {
                        if !result.stdout.contains(expected) {
                            issues.push(format!("enterprise license scan omitted {expected:?}"));
                        }
                    }
                }
                Assertion::LicenseEnterpriseJson => {
                    let exports: Vec<_> = std::fs::read_dir(project.path())
                        .expect("list isolated enterprise exports")
                        .filter_map(Result::ok)
                        .filter(|entry| {
                            entry.file_name().to_string_lossy().starts_with("license-scan-")
                                && entry.path().extension().is_some_and(|ext| ext == "json")
                        })
                        .collect();
                    let expected = serde_json::json!({
                        "total": 1,
                        "by_license": {"GPL-2.0-or-later": 1},
                        "violations": [{
                            "package": "pacman",
                            "license": "GPL-2.0-or-later",
                            "reason": "Copyleft license requires legal review"
                        }],
                        "unknown": [],
                        "unresolved_review": []
                    });
                    let actual = exports.first().and_then(|entry| {
                        std::fs::read_to_string(entry.path()).ok()
                    }).and_then(|content| serde_json::from_str::<serde_json::Value>(&content).ok());
                    if exports.len() != 1 || actual != Some(expected) {
                        issues.push("enterprise license export did not match the isolated installed pacman package".to_string());
                    }
                }
                Assertion::Artifact(relative) => {
                    let path = project.path().join(relative);
                    let artifact = std::fs::read_to_string(&path).ok().and_then(|contents| {
                        serde_json::from_str::<serde_json::Value>(&contents).ok()
                    });
                    if artifact.is_none() {
                        issues.push(format!(
                            "artifact {relative} was not written as valid JSON at {}",
                            path.display()
                        ));
                    }
                }
                Assertion::Fingerprint(fingerprint_case) => {
                    let artifact = match fingerprint_case.as_str() {
                        "snapshot-create" => fingerprint_data_dir.join("snapshots/index.json"),
                        "migrate-export" | "migrate-import" => project.path().join("manifest.json"),
                        "team-status" => project.path().join(".omg/team-status.json"),
                        _ => project.path().join("omg.lock"),
                    };
                    if !artifact.is_file() {
                        issues.push(format!("fingerprint artifact missing: {}", artifact.display()));
                    }
                }
                Assertion::SelfUpdateDowngradeRefusal => {
                    if !result.stderr.contains("Refusing to downgrade") {
                        issues.push("self-update did not refuse the offline downgrade".to_string());
                    }
                }
                Assertion::EnvShareMissingLock => {
                    if !result.stderr.contains("No omg.lock file found") {
                        issues.push("env share did not refuse without an omg.lock".to_string());
                    }
                }
                Assertion::DiffMissingLock => {
                    let missing = project.path().join("missing.lock");
                    if missing.symlink_metadata().is_ok()
                        || !result
                            .stderr
                            .contains("Failed to inspect lockfile missing.lock")
                    {
                        issues.push("diff did not refuse the requested missing lockfile".to_string());
                    }
                }
                Assertion::WorkspaceInitialized
                | Assertion::WorkspaceProjectAdded
                | Assertion::WorkspaceProjectListed
                | Assertion::WorkspaceProjectRemoved => {
                    let workspace_file = project.path().join("omg-workspace.toml");
                    let workspace = workspace_file
                        .symlink_metadata()
                        .ok()
                        .filter(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                        .and_then(|_| std::fs::read_to_string(&workspace_file).ok())
                        .and_then(|contents| toml::from_str::<toml::Value>(&contents).ok());
                    let valid = workspace.is_some_and(|workspace| {
                        let projects = workspace.get("projects").and_then(toml::Value::as_table);
                        workspace.get("name").and_then(toml::Value::as_str) == Some("smoke")
                            && workspace
                                .get("created_at")
                                .and_then(toml::Value::as_str)
                                .is_some_and(|timestamp| !timestamp.is_empty())
                            && if matches!(
                                assertion,
                                Assertion::WorkspaceInitialized | Assertion::WorkspaceProjectRemoved
                            ) {
                                projects.is_none_or(toml::map::Map::is_empty)
                            } else {
                                projects.is_some_and(|projects| {
                                    projects.len() == 1
                                        && projects.get("fixture").is_some_and(|fixture| {
                                            fixture.get("path").and_then(toml::Value::as_str)
                                                == Some(".")
                                                && fixture.get("depends_on").is_none_or(|deps| {
                                                    deps.as_array().is_some_and(Vec::is_empty)
                                                })
                                        })
                                })
                            }
                    });
                    if !valid {
                        issues.push("workspace command did not persist the expected private workspace state".to_string());
                    }
                    if matches!(assertion, Assertion::WorkspaceProjectListed) {
                        let lines: Vec<_> = result.stdout.lines().collect();
                        let numbered_projects = lines
                            .iter()
                            .filter(|line| {
                                line.trim_start().split_once(". ").is_some_and(|(number, _)| {
                                    number.parse::<usize>().is_ok()
                                })
                            })
                            .count();
                        if lines.iter().filter(|line| **line == "OMG Workspace: smoke").count() != 1
                            || lines.iter().filter(|line| **line == "  1. fixture → .").count() != 1
                            || numbered_projects != 1
                            || result.stdout.contains("No projects in workspace")
                        {
                            issues.push("workspace list did not render its one persisted project".to_string());
                        }
                    } else if matches!(assertion, Assertion::WorkspaceProjectRemoved)
                        && result
                            .stdout
                            .lines()
                            .filter(|line| *line == "✓ Removed project 'fixture'")
                            .count()
                            != 1
                    {
                        issues.push("workspace remove did not report the removed fixture".to_string());
                    }
                }
                Assertion::ContainerInstallerDigestRefusal => {
                    if !result.stderr.contains("Invalid installer digest: expected URL=SHA256")
                        || native_inventory_fixture::scaffold_state(project.path()).unwrap()
                            != *digest_before.as_ref().expect("digest refusal has a scaffold baseline")
                    {
                        issues.push("malformed installer digest did not refuse before scaffold changes".into());
                    }
                }
                Assertion::ContainerInitScaffold => {
                    let read_regular = |name: &str| {
                        let path = project.path().join(name);
                        path.symlink_metadata()
                            .ok()
                            .filter(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                            .and_then(|_| std::fs::read_to_string(path).ok())
                    };
                    let scaffold = read_regular("Dockerfile.omg").is_some_and(|text| {
                        let lines: Vec<_> = text.lines().collect();
                        let directives: Vec<_> = lines
                            .iter()
                            .filter_map(|line| line.split_once(' ').map(|(directive, _)| directive))
                            .filter(|directive| {
                                matches!(
                                    *directive,
                                    "FROM" | "RUN" | "WORKDIR" | "COPY" | "ADD" | "CMD" | "ENTRYPOINT"
                                )
                            })
                            .collect();
                        lines.first() == Some(&"FROM debian:bookworm")
                            && lines.last() == Some(&"CMD [\"/bin/bash\"]")
                            && directives == ["FROM", "RUN", "WORKDIR", "COPY", "CMD"]
                            && [
                                "RUN apt-get update && apt-get install -y \\",
                                "    curl wget git build-essential ca-certificates \\",
                                "    && rm -rf /var/lib/apt/lists/*",
                            ]
                            .iter()
                            .all(|required| lines.iter().filter(|line| *line == required).count() == 1)
                            && !text.contains("# WARNING: no pinned digest")
                    });
                    let ignored = [
                        ".dockerignore",
                        "Dockerfile.omg.dockerignore",
                        ".containerignore",
                    ]
                    .iter()
                    .all(|name| {
                        read_regular(name).is_some_and(|text| {
                            let lines: Vec<_> = text.lines().collect();
                            lines.starts_with(&["!.env", "!secrets.key"])
                                && lines.ends_with(&[
                                    "# added by omg container init",
                                    ".git", ".env", ".env.*", "!.env.example", "*.pem", "*.key",
                                    "id_rsa*", ".omg/",
                                ])
                        })
                    });
                    if !scaffold || !ignored {
                        issues.push("container init omitted its Debian scaffold or final credential exclusions".to_string());
                    }
                    if result
                        .stdout
                        .lines()
                        .filter(|line| *line == "  ✓ Created Dockerfile.omg")
                        .count()
                        != 1
                        || result
                            .stdout
                            .lines()
                            .filter(|line| line.contains("Base image: debian:bookworm"))
                            .count()
                            != 1
                    {
                        issues.push("container init did not report its generated Debian scaffold".to_string());
                    }
                }
                Assertion::ContainerRunArgv | Assertion::ContainerShellArgv | Assertion::ContainerBuildArgv => {
                    let capture = container_capture
                        .as_ref()
                        .expect("container argv assertion has an isolated fake engine");
                    let (operation, expected_args) = match case.id.as_str() {
                        "container-run-detached-argv" => ("run", vec![
                            "--detach".to_string(), "--name".to_string(), "smoke".to_string(),
                            "-w".to_string(), "/tmp/omg-smoke".to_string(),
                            "-e".to_string(), "SMOKE=1".to_string(), "-v".to_string(),
                            format!("{root}:/tmp/omg-smoke"), "--".to_string(),
                            "debian:bookworm".to_string(), "sh".to_string(),
                            "-c".to_string(), "printf smoke".to_string(),
                        ]),
                        "container-shell-argv" => ("run", vec![
                            "--rm".to_string(), "-it".to_string(), "--name".to_string(),
                            format!("{}-dev", project.path().file_name().unwrap().to_string_lossy()
                                .trim_matches(['.', '_', '-'])),
                            "-w".to_string(), "/tmp".to_string(),
                            "-e".to_string(), "TERM=xterm-256color".to_string(),
                            "-e".to_string(), "SMOKE=1".to_string(),
                            "-v".to_string(), format!("{root}:/app"),
                            "-v".to_string(), format!("{root}:/tmp/omg-smoke"),
                            "--".to_string(), "debian:bookworm".to_string(),
                            "/bin/bash".to_string(),
                        ]),
                        "container-build-argv" => ("build", vec![
                            "-f".to_string(), "Dockerfile".to_string(),
                            "-t".to_string(), "smoke:latest".to_string(),
                            "--no-cache".to_string(), "--build-arg".to_string(),
                            "SMOKE=1".to_string(), "--target".to_string(),
                            "dev".to_string(), "--".to_string(), root.clone(),
                        ]),
                        _ => unreachable!("validated container assertion row"),
                    };
                    let expected_argv: Vec<u8> = expected_args
                        .iter()
                        .flat_map(|arg| arg.as_bytes().iter().copied().chain(std::iter::once(0)))
                        .collect();
                    if !std::fs::read_to_string(capture.join("calls"))
                        .is_ok_and(|calls| calls == format!("version\n{operation}\n"))
                        || !std::fs::read(capture.join("argv"))
                            .is_ok_and(|argv| argv == expected_argv)
                    {
                        issues.push("container command did not delegate exact argv".to_string());
                    }
                }
                Assertion::UpdateFastOutput
                | Assertion::WatchTaskRerun
                | Assertion::UpdateTurboOutput
                | Assertion::DaemonForegroundLifecycle
                | Assertion::SearchOfficialLimitThree
                | Assertion::SearchOfficialTreeOutput
                | Assertion::NativeTreeInstalled
                | Assertion::NativeTreeAbsent
                | Assertion::NativeAptTreeRollback
                | Assertion::NativeOrphanRemoved
                | Assertion::NativeCount
                | Assertion::StatusNativeFast
                | Assertion::StatusNativeFull
                | Assertion::OutdatedNativeCount
                | Assertion::OutdatedJsonNativeCount
                | Assertion::DoctorNativeBackend
                | Assertion::DoctorCapabilityCleanup
                | Assertion::DoctorEolState
                | Assertion::DoctorNetworkState
                | Assertion::DoctorNetworkLiveState
                | Assertion::InfoNativePackage
                | Assertion::RuntimeVersionRemoved
                | Assertion::RuntimeListState
                | Assertion::RuntimeSwitchState
                | Assertion::RuntimeRustInstalled
                // Test mode always opts out, so only the real guest can prove
                // enabled privacy status after opt-in.
                | Assertion::PrivacyStatusEnabled => {
                    unreachable!("QEMU-only assertion executed in the hermetic portable lane")
                }
            }
        }

        for path in match case.id.as_str() {
            "audit-secrets" => &["project/config.txt", "outside.txt"][..],
            "audit-secrets-critical" => &["project/critical/key.pem"][..],
            _ => &[][..],
        } {
            if let Err(error) = std::fs::remove_file(project.path().join(path)) {
                issues.push(format!("failed to remove secret fixture {path}: {error}"));
            }
        }

        let actual_ux = if issues.is_empty() { "pass" } else { "fail" };
        if actual_ux != "pass" {
            failures.push(format!("{}: {}", case.id, issues.join("; ")));
        }
        let issue_summary = if issues.is_empty() {
            "none".to_string()
        } else {
            issues.join("; ")
        };
        writeln!(
            index,
            "{}\t{command}\t{}\t{expected_exit}\t{}\t{}\t{}\t{elapsed_ms:.1}\t{}\t{actual_ux}",
            case.id,
            case.safety.as_str(),
            result.exit_code,
            result.stdout.len(),
            result.stderr.len(),
            issue_summary.replace('\t', " ")
        )
        .expect("write CLI behavior index row");

        if let Some(dir) = &evidence_dir {
            let transcript = format!(
                "command: {command}\nsafety: {}\nexpected_exit: {expected_exit}\nexit: {}\nelapsed_ms: {elapsed_ms:.1}\nissues: {issue_summary}\nux_verdict: {actual_ux}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                case.safety.as_str(),
                result.exit_code,
                result.stdout,
                result.stderr
            );
            std::fs::write(
                dir.join(format!("{:03}-{}.txt", number + 1, case.id)),
                transcript,
            )
            .expect("write CLI behavior transcript");
        }
    }

    eprintln!(
        "[native-inventory-coverage] unavailable_rows={native_unavailable}; unavailable rows are not native admission"
    );
    if let Some(dir) = evidence_dir {
        std::fs::write(dir.join("index.tsv"), index).expect("write CLI behavior index");
    }
    assert!(
        failures.is_empty(),
        "CLI behavior inventory failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn root_help_prioritizes_common_commands() {
    let result = run_omg(&["--help"]);

    result.assert_success();
    result.assert_stdout_contains("Usage: omg");
    result.assert_stdout_contains("search");
    assert!(!result.stdout.contains("enterprise"), "{}", result.stdout);
    result.assert_stdout_contains("omg --help --all-commands");
}

#[test]
fn redirected_status_has_no_terminal_escape_sequences() {
    let result = run_omg(&["status"]);

    result.assert_success();
    assert!(
        !result.stdout.contains('\u{1b}'),
        "redirected status output contains terminal escapes: {:?}",
        result.stdout
    );
}

#[test]
fn tui_commands_require_an_attended_terminal() {
    for args in [&["dash"][..], &["team", "dashboard"][..]] {
        let result = run_omg(args);

        assert!(!result.success, "{args:?} unexpectedly succeeded");
        assert!(
            result.stderr.contains("requires an interactive terminal"),
            "{args:?} produced an unclear error: {}",
            result.stderr
        );
        assert!(
            !result.combined_output().contains('\u{1b}'),
            "{args:?} emitted terminal escapes without a terminal"
        );
    }
}

#[test]
fn all_commands_help_exposes_advanced_commands() {
    let result = run_omg(&["--help", "--all-commands"]);

    result.assert_success();
    result.assert_stdout_contains("enterprise");
    result.assert_stdout_contains("workspace");
}

#[test]
fn completions_help_stays_scoped_after_the_shell_argument() {
    let result = run_omg(&["completions", "bash", "--help"]);

    result.assert_success();
    result.assert_stdout_contains("Generate shell completions");
    result.assert_stdout_contains("Usage: omg completions");
    assert!(
        !result.stdout.contains("Essential Commands"),
        "{}",
        result.stdout
    );
}

#[cfg(unix)]
#[test]
fn closed_stdout_uses_sigpipe_without_a_panic_report() {
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Stdio};

    let runtime_dir = tempfile::tempdir().expect("runtime directory");
    let (reader, writer) = UnixStream::pair().expect("stdout socket pair");
    drop(reader);
    let writer = std::os::fd::OwnedFd::from(writer);

    let child = Command::new(common::fixture_cli_path())
        .arg("daemon-status")
        .env("OMG_DISABLE_DAEMON", "1")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .env("XDG_RUNTIME_DIR", runtime_dir.path())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn omg with closed stdout");
    let output = child.wait_with_output().expect("wait for omg");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.signal(), Some(nix::libc::SIGPIPE));
    assert!(
        !stderr.contains("panicked"),
        "unexpected panic report: {stderr}"
    );
}

// =======================
// CORE PACKAGE MANAGEMENT
// =======================

mod install_tests {
    use super::*;

    #[test]
    fn test_install_help() {
        let result = run_omg(&["install", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("install");
    }

    // Contract: installing a package that exists nowhere must FAIL and name the
    // cause (observed: "Error: Package not found in official repos"). The old
    // `!success || ...` disjunction also passed when install wrongly succeeded.
    #[test]
    fn test_install_nonexistent() {
        let project = TestProject::for_distro("arch");
        #[cfg(feature = "arch")]
        let proxy = crate::recovery_fixture::RejectedProxy::new();
        #[cfg(feature = "arch")]
        let environment = proxy.env();
        #[cfg(not(feature = "arch"))]
        let environment = Vec::new();
        let result = project.run_with_env(
            &[
                "install",
                "--yes",
                "package-that-definitely-does-not-exist-12345",
            ],
            &environment,
        );
        #[cfg(feature = "arch")]
        assert_eq!(proxy.requests(), 0, "offline missing lookup contacted RPC");
        assert_eq!(result.exit_code, 1, "{}", result.combined_output());
        #[cfg(feature = "arch")]
        result.assert_stderr_contains("Package 'package-that-definitely-does-not-exist-12345' not found. Suggestion: use 'omg search' to check available package names");
        assert!(!result.combined_output().contains("transport failed"));
        project.close_checked();
        result.assert_failure();
        let combined = result.combined_output();
        assert!(
            combined.to_lowercase().contains("not found"),
            "Failure must name the missing package cause: {combined}"
        );
    }

    // Contract: dry-run exits 0 and explicitly promises no changes
    // (observed: "No changes will be made (dry run)").
    #[test]
    #[cfg(feature = "arch")] // The installed package fixture is pacman.
    fn test_install_dry_run() {
        let result = run_omg(&["install", "--dry-run", "pacman"]);
        result.assert_success();
        let combined = result.combined_output();
        assert!(
            combined
                .to_lowercase()
                .contains("no changes will be made (dry run)"),
            "Dry run must state that no changes are made: {combined}"
        );
        result.assert_no_ansi();
    }
}

mod remove_tests {
    use super::*;

    #[test]
    fn test_remove_help() {
        let result = run_omg(&["remove", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("remove");
    }

    #[test]
    fn test_remove_nonexistent() {
        let result = run_omg(&["remove", "package-never-installed-xyz", "--yes"]);
        result.assert_success();
        result.assert_stdout_contains("Remove");
        result.assert_no_ansi();
    }
}

mod update_tests {
    use super::*;

    #[test]
    fn test_update_help() {
        let result = run_omg(&["update", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("update");
    }

    // Contract: --check lists pending updates without refreshing package
    // databases or requesting elevation.
    #[test]
    fn test_update_dry_run() {
        let result = run_omg(&["update", "--check"]);
        result.assert_success();
        result.assert_stdout_contains("Checking for updates · cached");
        result.assert_no_ansi();
        assert!(
            !result.stdout.contains("Synced"),
            "--check refreshed package metadata"
        );
        for flag in ["--dry-run", "--no-sync"] {
            let preview = run_omg(&["update", flag]);
            preview.assert_success();
            assert!(
                !preview.stdout.contains("Synced"),
                "{flag} refreshed package metadata: {}",
                preview.stdout
            );
        }
    }
}

// ====================
// RUNTIME MANAGEMENT
// ====================

mod runtime_tests {
    use super::*;

    #[test]
    fn test_hook_bash() {
        let result = run_omg(&["hook", "bash"]);
        result.assert_success();
        result.assert_stdout_contains("eval");
    }

    #[test]
    fn test_hook_zsh() {
        let result = run_omg(&["hook", "zsh"]);
        result.assert_success();
        result.assert_stdout_contains("eval");
    }

    #[test]
    fn test_hook_fish() {
        let result = run_omg(&["hook", "fish"]);
        result.assert_success();
        // Fish hook generation in src/hooks/mod.rs uses `source` instead of
        // the `eval` emitted for POSIX shells.
        result.assert_stdout_contains("source");
    }

    #[test]
    fn test_use_invalid_runtime() {
        let result = run_omg(&["use", "invalid-runtime", "1.0.0"]);
        assert!(!result.success, "Should fail for invalid runtime");
    }

    #[test]
    fn test_which_help() {
        let result = run_omg(&["which", "--help"]);
        result.assert_success();
    }

    #[test]
    fn redirected_runtime_install_output_has_no_ansi() {
        let project = TestProject::new();
        let result = project.run(&["use", "python", "3.12.0"]);
        result.assert_success();
        result.assert_no_ansi();
    }
}

// ===================
// PROJECT WORKFLOWS
// ===================

mod project_tests {
    use super::*;

    #[test]
    fn test_run_help() {
        let result = run_omg(&["run", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("run");
    }

    #[test]
    fn test_new_help() {
        let result = run_omg(&["new", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("template");
    }

    #[test]
    fn test_tool_help() {
        let result = run_omg(&["tool", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("tool");
    }

    #[test]
    fn test_tool_list() {
        let result = run_omg(&["tool", "list"]);
        let output = result.combined_output();
        assert!(
            result.success || output.to_lowercase().contains("no tools"),
            "Tool list should succeed or explain that no tools are installed: {output}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn removing_a_managed_tool_preserves_unrelated_dangling_links() {
        use std::os::unix::fs::symlink;

        let project = TestProject::new();
        let data = project.data_dir.path();
        let bin = data.join("bin");
        let tool = data.join("tools/cargo/omg-removal-fixture");
        let installed = tool.join("bin/managed");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(&installed, b"managed tool fixture").unwrap();
        symlink(&installed, bin.join("managed")).unwrap();
        let unrelated = data.join("tools/cargo/omg-removal-fixture-other/bin/foreign");
        symlink(&unrelated, bin.join("foreign")).unwrap();

        let result = project.run(&["tool", "remove", "omg-removal-fixture"]);
        result.assert_success();
        assert!(!tool.exists());
        assert!(std::fs::symlink_metadata(bin.join("managed")).is_err());
        assert_eq!(std::fs::read_link(bin.join("foreign")).unwrap(), unrelated);
        project.close_checked();
    }
}

// ====================
// ENVIRONMENT & TEAM
// ====================

mod env_tests {
    use super::*;

    #[test]
    fn test_env_help() {
        let result = run_omg(&["env", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("env");
    }

    #[test]
    fn test_team_help() {
        let result = run_omg(&["team", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("team");
    }

    #[test]
    fn test_hooks_help() {
        let result = run_omg(&["hooks", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("hooks");
    }

    #[test]
    fn git_hook_uninstall_preserves_composed_and_custom_automation() {
        let repository = tempfile::tempdir().unwrap();
        let hooks = repository.path().join("managed-hooks");
        assert!(
            fixture_git_command(repository.path())
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        assert_fixture_git_identity(repository.path());
        assert!(
            fixture_git_command(repository.path())
                .args(["config", "core.hooksPath", hooks.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        run_omg_in_dir(&["hooks", "install"], repository.path()).assert_success();
        let pre_commit = hooks.join("pre-commit");
        let composed = format!(
            "{}\n# custom automation\ncustom_check\n",
            std::fs::read_to_string(&pre_commit).unwrap()
        );
        let custom = "#!/bin/sh\n# OMG integration notes\ncustom_check\n";
        std::fs::write(&pre_commit, &composed).unwrap();
        std::fs::write(hooks.join("post-merge"), custom).unwrap();
        run_omg_in_dir(&["hooks", "install"], repository.path()).assert_success();
        let status = run_omg_in_dir(&["hooks", "status"], repository.path());
        status.assert_success();
        status.assert_stdout_contains("unrecognized or modified");
        let result = run_omg_in_dir(&["hooks", "uninstall"], repository.path());
        result.assert_success();
        result.assert_stdout_contains("Removed 1 hook(s)");
        assert_eq!(std::fs::read_to_string(pre_commit).unwrap(), composed);
        assert_eq!(
            std::fs::read_to_string(hooks.join("post-merge")).unwrap(),
            custom
        );
        assert!(!hooks.join("post-checkout").exists());
    }

    #[test]
    fn test_snapshot_help() {
        let result = run_omg(&["snapshot", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("snapshot");
    }

    #[test]
    fn redirected_snapshot_output_has_no_ansi() {
        for args in [
            ["snapshot", "create", "--message", "smoke"].as_slice(),
            ["snapshot", "list"].as_slice(),
            ["snapshot", "restore", "missing", "--dry-run"].as_slice(),
        ] {
            run_omg(args).assert_no_ansi();
        }
    }

    #[test]
    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    fn redirected_environment_drift_output_has_no_ansi() {
        let project = TestProject::new();
        let capture = project.run(&["env", "capture"]);
        capture.assert_success();
        capture.assert_no_ansi();

        let check = project.run(&["env", "check"]);
        check.assert_success();
        check.assert_no_ansi();
    }
}

// ==================
// CONTAINER & CI
// ==================

mod devops_tests {
    use super::*;

    #[test]
    fn test_container_help() {
        let result = run_omg(&["container", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("container");
    }

    #[test]
    fn test_ci_help() {
        let result = run_omg(&["ci", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("ci");
    }
}

// ========================
// SECURITY & COMPLIANCE
// ========================

mod security_tests {
    use super::*;

    #[test]
    fn test_audit_help() {
        let result = run_omg(&["audit", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("audit");
    }

    #[test]
    fn test_audit_sbom_help() {
        let result = run_omg(&["audit", "sbom", "--help"]);
        result.assert_success();
    }

    #[test]
    fn test_audit_secrets_help() {
        let result = run_omg(&["audit", "secrets", "--help"]);
        result.assert_success();
    }

    #[test]
    fn test_audit_licenses_help() {
        let result = run_omg(&["audit", "licenses", "--help"]);
        result.assert_success();
    }

    #[test]
    #[cfg(feature = "license")]
    fn test_account_help() {
        let result = run_omg(&["account", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("link");
    }

    #[test]
    #[cfg(feature = "license")]
    fn account_link_does_not_prompt_without_a_terminal() {
        let result = run_omg_with_env(
            &["account", "link", "invalid-token"],
            &[
                ("HTTP_PROXY", "http://127.0.0.1:9"),
                ("HTTPS_PROXY", "http://127.0.0.1:9"),
            ],
        );

        result.assert_failure();
        assert!(
            !result.stdout.contains("Your name") && !result.stdout.contains("Your email"),
            "non-interactive account linking must not consume stdin:\n{}",
            result.stdout
        );
    }

    #[test]
    #[cfg(not(feature = "license"))]
    fn account_is_explicitly_unavailable_without_license_feature() {
        let result = run_omg(&["account", "--help"]);
        assert_eq!(result.exit_code, 2);
        result.assert_stderr_contains("unrecognized subcommand 'account'");
    }
}

// ====================
// SYSTEM MANAGEMENT
// ====================

mod system_tests {
    use super::*;

    #[test]
    fn config_access_errors_never_report_missing_or_valid_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let project = TestProject::new();
        project
            .run(&["config", "set", "aur.build_concurrency", "2"])
            .assert_success();
        let config = project.config_dir.path().join("config.toml");
        let original = std::fs::read(&config).unwrap();
        std::fs::set_permissions(
            project.config_dir.path(),
            std::fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        let validate = project.run(&["config", "validate"]);
        let reset = project.run(&["config", "reset", "--yes"]);
        std::fs::set_permissions(
            project.config_dir.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        for result in [validate, reset] {
            result.assert_failure();
            assert!(
                result.stderr.to_lowercase().contains("permission denied"),
                "{}",
                result.stderr
            );
            assert!(!result.stdout.contains("using defaults"));
            assert!(!result.stdout.contains("No config file"));
        }
        assert_eq!(std::fs::read(&config).unwrap(), original);
        assert!(
            !project
                .config_dir
                .path()
                .join("config.toml.backup")
                .exists()
        );
        project.run(&["config", "validate"]).assert_success();
        project.close_checked();
    }

    #[test]
    fn config_reset_backup_never_overwrites_a_linked_external_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for symbolic in [true, false] {
            let project = TestProject::new();
            let config = project.config_dir.path().join("config.toml");
            let backup = project.config_dir.path().join("config.toml.backup");
            let outside = tempfile::tempdir().unwrap();
            let sentinel = outside.path().join("unrelated-file");
            std::fs::write(&sentinel, b"unrelated data").unwrap();
            project
                .run(&["config", "set", "aur.build_concurrency", "2"])
                .assert_success();
            let original = std::fs::read(&config).unwrap();
            if symbolic {
                symlink(&sentinel, &backup).unwrap();
            } else {
                std::fs::hard_link(&sentinel, &backup).unwrap();
            }
            project.run(&["config", "reset", "--yes"]).assert_success();
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated data");
            assert_eq!(std::fs::read(&backup).unwrap(), original);
            let metadata = std::fs::symlink_metadata(&backup).unwrap();
            assert!(metadata.is_file());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            project.close_checked();
            outside.close().unwrap();
        }
    }

    #[test]
    fn config_reset_preserves_backup_and_refuses_backup_failure() {
        let project = TestProject::new();
        let config = project.config_dir.path().join("config.toml");
        let backup = project.config_dir.path().join("config.toml.backup");
        project.run(&["config", "reset", "--yes"]).assert_success();
        assert!(!config.exists() && !backup.exists());
        project
            .run(&["config", "set", "aur.build_concurrency", "2"])
            .assert_success();
        let original = std::fs::read(&config).unwrap();
        std::fs::create_dir(&backup).unwrap();
        std::fs::write(backup.join("sentinel"), b"keep").unwrap();
        let refused = project.run(&["config", "reset", "--yes"]);
        refused.assert_failure();
        assert!(!refused.stdout.contains("Configuration reset to defaults"));
        assert_eq!(std::fs::read(&config).unwrap(), original);
        assert_eq!(std::fs::read(backup.join("sentinel")).unwrap(), b"keep");
        std::fs::remove_file(backup.join("sentinel")).unwrap();
        std::fs::remove_dir(&backup).unwrap();
        project.run(&["config", "reset", "--yes"]).assert_success();
        assert_eq!(std::fs::read(&backup).unwrap(), original);
        let reset = std::fs::read_to_string(&config).unwrap();
        let parsed: toml::Value = toml::from_str(&reset).unwrap();
        assert_eq!(parsed["aur"]["build_concurrency"].as_integer(), Some(1));
        project.run(&["config", "validate"]).assert_success();
        assert_eq!(std::fs::read(&backup).unwrap(), original);
        project.close_checked();
    }

    #[test]
    fn config_values_round_trip_and_rejected_writes_preserve_state() {
        let project = TestProject::new();
        let config = project.config_dir.path().join("config.toml");
        for (key, value) in [
            ("telemetry.enabled", "false"),
            ("aur.build_concurrency", "2"),
            ("aur.enable_ccache", "true"),
            ("aur.enable_sccache", "false"),
            ("aur.secure_makepkg", "true"),
            ("aur.makeflags", "-j2"),
        ] {
            project
                .run(&["config", "set", key, "--", value])
                .assert_success();
            let read = project.run(&["config", "get", key]);
            read.assert_success();
            assert_eq!(read.stdout.trim(), value, "wrong stored value for {key}");
        }
        let before = std::fs::read(&config).expect("persisted configuration");
        for (key, value, diagnostic) in [
            ("telemetry.enabled", "perhaps", "Invalid boolean"),
            ("aur.build_concurrency", "0", "concurrency"),
            ("aur.build_concurrency", "many", "Invalid number"),
            ("unknown.setting", "true", "Unknown config key"),
        ] {
            let rejected = project.run(&["config", "set", key, value]);
            rejected.assert_failure();
            assert!(rejected.stderr.contains(diagnostic), "{}", rejected.stderr);
            assert_eq!(
                std::fs::read(&config).unwrap(),
                before,
                "rejected {key} changed config"
            );
        }
        let read = project.run(&["config", "get", "aur.build_concurrency"]);
        read.assert_success();
        assert_eq!(read.stdout.trim(), "2");
        project.run(&["config", "validate"]).assert_success();
        assert_eq!(std::fs::read(&config).unwrap(), before);
        project.close_checked();
    }

    #[test]
    fn test_doctor_help() {
        let result = run_omg(&["doctor", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("doctor");
    }

    #[test]
    fn test_doctor_run() {
        let result = run_omg(&["doctor"]);
        // Doctor should always work (shows diagnostic info)
        assert!(result.success, "Doctor command should succeed");
    }

    #[test]
    fn test_config_help() {
        let result = run_omg(&["config", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("config");
    }

    #[test]
    fn test_config_list() {
        let result = run_omg(&["config", "list"]);
        // Should render the configuration header with real settings
        result.assert_success();
        result.assert_stdout_contains("OMG Configuration");
    }

    #[test]
    fn test_daemon_help() {
        let result = run_omg(&["daemon", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("daemon");
    }

    #[test]
    fn test_daemon_status_basic() {
        let result = run_omg(&["daemon-status"]);
        // On Unix, daemon-status always exits 0 and prints its header,
        // whether the daemon is reachable or not (daemon_status.rs:17-90).
        result.assert_success();
        result.assert_stdout_contains("Daemon Status");
    }

    #[test]
    fn test_history_help() {
        let result = run_omg(&["history", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("history");
    }

    #[test]
    fn test_rollback_help() {
        let result = run_omg(&["rollback", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("rollback");
    }

    #[test]
    fn test_migrate_help() {
        let result = run_omg(&["migrate", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("migrate");
    }
}

// ================
// UI & UTILITIES
// ================

mod ui_tests {
    use super::*;

    #[test]
    fn test_dash_help() {
        let result = run_omg(&["dash", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("dash");
    }

    #[test]
    fn test_stats_help() {
        let result = run_omg(&["stats", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("stats");
    }

    #[test]
    fn test_metrics_help() {
        let result = run_omg(&["metrics", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("metrics");
    }

    #[test]
    fn test_completions_bash() {
        let result = run_omg(&["completions", "bash", "--stdout"]);
        result.assert_success();
        // Should generate bash completion script
        assert!(!result.stdout.is_empty());
    }

    #[test]
    fn test_completions_fish() {
        let result = run_omg(&["completions", "fish", "--stdout"]);
        result.assert_success();
        assert!(!result.stdout.is_empty());
    }

    #[test]
    fn test_completions_powershell() {
        let result = run_omg(&["completions", "powershell", "--stdout"]);
        result.assert_success();
        assert!(!result.stdout.is_empty());
    }

    #[test]
    fn redirected_completion_install_output_has_no_ansi() {
        let home = tempfile::TempDir::new().expect("temporary home");
        let result = run_omg_with_env(
            &["completions", "bash"],
            &[("HOME", home.path().to_str().expect("UTF-8 temporary path"))],
        );
        result.assert_success();
        result.assert_no_ansi();
        assert!(
            home.path()
                .join(".local/share/bash-completion/completions/omg")
                .is_file()
        );
    }

    #[test]
    fn test_generate_man_help() {
        let result = run_omg(&["generate-man", "--help"]);
        result.assert_success();
    }

    #[test]
    fn test_diff_help() {
        let result = run_omg(&["diff", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("diff");
    }
}

// ===================
// ENTERPRISE & FLEET
// ===================

mod enterprise_tests {
    use super::*;

    #[test]
    fn test_fleet_help() {
        let result = run_omg(&["fleet", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("fleet");
    }

    #[test]
    fn test_enterprise_help() {
        let result = run_omg(&["enterprise", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("enterprise");
    }
}

// ==============
// META COMMANDS
// ==============

mod meta_tests {
    use super::*;

    #[test]
    fn test_self_update_help() {
        let result = run_omg(&["self-update", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("update");
    }

    // REMOVED (WRONG-CONTRACT): `self-update --check` — there is no --check flag
    // (src/cli/args.rs:484-491), so this gated test failed whenever network tests
    // were enabled. The downgrade-protection replacement lives in
    // e2e_system_commands.rs::test_self_update_downgrade_protection.

    #[test]
    fn test_init_help() {
        let result = run_omg(&["init", "--help"]);
        result.assert_success();
        result.assert_stdout_contains("init");
    }
}

// ===================
// PACKAGE OPERATIONS
// ===================

#[cfg(feature = "arch")]
mod package_ops_tests {
    use super::*;

    // WRONG-CONTRACT FIX: `clean` takes flags (--cache/--orphans), not positional
    // subcommands (src/cli/args.rs:172-189). The old invocations were clap errors
    // whose message happened to contain "cache"/"orphans", so they passed vacuously.
    #[test]
    #[cfg(feature = "arch")] // Cache cleanup support and this preview are Arch-specific.
    fn test_clean_cache_dry_run() {
        let result = run_omg(&["clean", "--cache", "--dry-run"]);
        result.assert_success();
        result.assert_no_ansi();
        let output = result.stdout;
        assert!(
            output.contains("Would clear package cache"),
            "Dry run must preview the cache cleanup: {output}"
        );
        assert!(
            output.contains("No changes made (dry run)"),
            "Dry run must promise no mutations: {output}"
        );
    }

    #[test]
    #[cfg(feature = "arch")] // This fixture supplies Arch orphan metadata.
    fn test_clean_orphans_dry_run() {
        let result = run_omg(&["clean", "--orphans", "--dry-run"]);
        result.assert_success();
        result.assert_no_ansi();
        let output = result.stdout;
        assert!(
            output.contains("Would remove") && output.to_lowercase().contains("orphan"),
            "Dry run must preview orphan removal: {output}"
        );
        assert!(
            output.contains("No changes made (dry run)"),
            "Dry run must promise no mutations: {output}"
        );
    }
}

// ==============
// ERROR HANDLING
// ==============

mod error_tests {
    use super::*;

    #[test]
    fn test_invalid_command() {
        let result = run_omg(&["this-command-does-not-exist"]);
        assert!(!result.success, "Should fail for invalid command");
        let combined = result.combined_output();
        assert!(
            combined.contains("error")
                || combined.contains("not found")
                || combined.contains("unrecognized"),
            "Should show error message"
        );
    }

    #[test]
    fn test_invalid_subcommand() {
        let result = run_omg(&["audit", "invalid-subcommand"]);
        assert!(!result.success);
    }

    #[test]
    fn test_missing_required_arg() {
        let result = run_omg(&["info"]);
        assert!(!result.success, "Should fail when package name missing");
    }

    // RE-CONTRACTED: --json/--quiet are GLOBAL args (src/cli/args.rs:24-29), not
    // conflicting search flags — the invocation is valid and must exit 0 with
    // machine-readable JSON on stdout.
    #[test]
    fn test_global_json_flag_emits_json() {
        let result = run_omg(&["search", "--json", "--quiet", "test"]);
        result.assert_success();
        let parsed: serde_json::Value =
            serde_json::from_str(result.stdout.trim()).expect("search --json must emit valid JSON");
        assert!(
            parsed.is_array(),
            "search --json must emit a JSON array, got: {parsed}"
        );
    }
}

// =======================
// CROSS-COMMAND WORKFLOWS
// =======================

mod workflow_tests {
    use super::*;

    #[test]
    #[cfg(feature = "arch")] // This fixture resolves git through the Arch fast info path.
    fn test_search_then_info() {
        // Workflow: search for package, then get info
        let search_result = run_omg(&["search", "git"]);
        search_result.assert_success();

        let info_result = run_omg(&["info", "git"]);
        info_result.assert_success();

        let verbose_info = run_omg(&["--verbose", "info", "git"]);
        verbose_info.assert_success();
        verbose_info.assert_no_ansi();
    }

    #[test]
    fn test_status_then_explicit() {
        // Workflow: check status, list explicit packages
        let status_result = run_omg(&["status"]);
        status_result.assert_success();
        status_result.assert_no_ansi();

        let verbose_status = run_omg(&["--verbose", "status"]);
        verbose_status.assert_success();
        verbose_status.assert_no_ansi();

        let explicit_result = run_omg(&["explicit"]);
        explicit_result.assert_success();
        explicit_result.assert_no_ansi();
    }
}
