//! Compiled parser contracts and isolated Doctor output contracts.
//! Parser checks prove grammar; Doctor checks execute the CLI with local fixtures.
#[path = "support/cli_surface.rs"]
mod cli_surface;
pub mod common;

use clap::{Arg, ArgAction, ArgGroup, Command, CommandFactory, Parser, error::ErrorKind};
use omg_lib::cli::{Cli, Commands};
use serde_json::{Value, json};

#[cfg(unix)]
#[test]
fn invalid_argument_bytes_never_reach_dispatch_or_diagnostics() -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let home = tempfile::tempdir()?;
    let invalid = std::ffi::OsStr::from_bytes(b"private-argument-sentinel-\xff");
    let result = std::process::Command::new(common::fixture_cli_path())
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .arg("--version")
        .arg(invalid)
        .output()?;
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(
        std::str::from_utf8(&result.stderr)?.trim(),
        "Error: Argument 2 is not valid UTF-8"
    );
    Ok(())
}

#[test]
fn extra_dash_on_info_is_a_usage_error() {
    let project = common::TestProject::new();
    for args in [["info", "-", "fd"], ["info", "fd", "-"]] {
        let result = project.run(&args);
        assert_eq!(result.exit_code, 2, "{}", result.combined_output());
        assert!(result.stdout.is_empty());
        assert!(result.stderr.contains("unexpected argument"));
    }
    project.close_checked();
}

#[test]
fn status_failure_keeps_error_for_reporter_without_rendering_it() {
    use omg_lib::cli::tea::{Cmd, Model, StatusModel, StatusMsg, View};

    let mut model = StatusModel::new();
    let cause = "private-status-failure-sentinel";
    let command = model.update(StatusMsg::Error(cause.to_string()));
    assert_eq!(model.error.as_deref(), Some(cause));
    let Cmd::View(View::Error(message)) = command else {
        panic!("status failure must propagate its error to the process reporter");
    };
    assert_eq!(message, format!("Status check failed: {cause}"));
    assert!(
        model.view().trim().is_empty(),
        "status must leave failure output to the process reporter"
    );
}

#[test]
fn status_reports_malformed_private_state_once_and_preserves_bytes() -> anyhow::Result<()> {
    let project = common::TestProject::for_distro("fedora");
    let path = project.data_dir.path().join("mock_state_dnf.json");
    let valid = serde_json::to_vec(&json!({
        "installed": {"git": "2.43.0"},
        "available": {"git": "2.43.0"}
    }))?;
    std::fs::write(&path, &valid)?;
    let control = project.run_with_env(&["status"], &[("OMG_TEST_COMMAND_TIMEOUT_SECS", "10")]);
    assert!(control.success, "{}", control.combined_output());
    assert_eq!(control.exit_code, 0);
    assert!(control.stdout.contains("1 packages installed"));
    assert!(control.stderr.is_empty(), "{:?}", control.stderr);
    assert_eq!(std::fs::read(&path)?, valid);

    let malformed = b"invalid private status fixture json\n";
    std::fs::write(&path, malformed)?;
    let failed = project.run_with_env(&["status"], &[("OMG_TEST_COMMAND_TIMEOUT_SECS", "10")]);
    assert_eq!(std::fs::read(&path)?, malformed);
    project.close_checked();
    assert!(!failed.success);
    assert_eq!(failed.exit_code, 1, "{}", failed.combined_output());
    let cause = "failed to parse mock state";
    assert!(failed.stderr.contains("Status check failed"));
    assert_eq!(
        failed.stderr.matches(cause).count(),
        1,
        "{:?}",
        failed.stderr
    );
    assert!(
        !failed.stdout.contains("Status failed") && !failed.stdout.contains(cause),
        "status rendered a second failure: {:?}",
        failed.stdout
    );
    Ok(())
}

#[cfg(unix)]
fn run_team_hook_fixture(
    project: &common::TestProject,
    program: &std::path::Path,
    args: &[&str],
) -> anyhow::Result<std::process::Output> {
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .current_dir(project.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", project.home_dir.path())
        .env("XDG_DATA_HOME", project.data_dir.path())
        .env("XDG_CONFIG_HOME", project.config_dir.path())
        .env("OMG_DATA_DIR", project.data_dir.path())
        .env("OMG_CONFIG_DIR", project.config_dir.path())
        .env("OMG_TEST_MODE", "1")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .env("OMG_DISABLE_DAEMON", "1")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .process_group(0)
        .spawn()?;
    let group = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if start.elapsed() >= Duration::from_secs(10) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    match nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
        Err(error) => return Err(error.into()),
    }
    child.wait()?;
    let status = status.ok_or_else(|| anyhow::anyhow!("team hook fixture timed out"))?;
    use std::io::{Read as _, Seek as _};
    let read_output = |mut file: std::fs::File| -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            file.metadata()?.len() <= 262_144,
            "fixture output too large"
        );
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    Ok(std::process::Output {
        status,
        stdout: read_output(stdout)?,
        stderr: read_output(stderr)?,
    })
}

#[cfg(unix)]
#[test]
fn team_hooks_execute_the_pinned_cli_with_literal_path_bytes() -> anyhow::Result<()> {
    let source = common::fixture_cli_path();
    let hash = common::fixture_program_hash(&source);
    for name in [
        "omg-normal",
        "omg space'apostrophe",
        "omg$(touch hook-marker)",
        "omg`touch hook-marker`",
        "omg\";touch hook-marker;#",
    ] {
        let project = common::TestProject::new();
        let copied = project.path().join(name);
        std::fs::copy(&source, &copied)?;
        assert_eq!(common::fixture_program_hash(&copied), hash);
        std::fs::create_dir_all(project.path().join(".git/hooks"))?;
        let init = run_team_hook_fixture(&project, &copied, &["team", "init", "fixture-team"])?;
        assert!(init.status.success(), "{name}: {init:?}");
        let lock = project.path().join("omg.lock");
        let lock_bytes = b"deliberately invalid fixture lock\n";
        std::fs::write(&lock, lock_bytes)?;
        let direct = run_team_hook_fixture(&project, &copied, &["env", "check"])?;
        assert!(!direct.status.success(), "invalid lock must fail");
        let direct_stdout = String::from_utf8(direct.stdout)?;
        assert!(direct_stdout.contains("Checking for environment drift"));
        for hook in ["post-merge", "post-checkout"] {
            let hook_path = project.path().join(".git/hooks").join(hook);
            let before = std::fs::read(&hook_path)?;
            let output = run_team_hook_fixture(
                &project,
                std::path::Path::new("/bin/sh"),
                &[hook_path.to_str().unwrap()],
            )?;
            assert!(output.status.success(), "{name}/{hook}: {output:?}");
            assert!(
                !project.path().join("hook-marker").exists(),
                "{name}/{hook} evaluated executable path bytes"
            );
            let stdout = String::from_utf8(output.stdout)?;
            assert!(stdout.contains(&direct_stdout), "{name}/{hook}: {stdout:?}");
            assert_eq!(std::fs::read(&hook_path)?, before);
            assert_eq!(std::fs::read(&lock)?, lock_bytes);
        }
        project.close_checked();
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn team_initialization_preserves_existing_git_hooks() -> anyhow::Result<()> {
    let project = common::TestProject::new();
    let hooks = project.path().join(".git/hooks");
    std::fs::create_dir_all(&hooks)?;
    let sentinel = b"#!/bin/sh\nprintf 'existing private automation\\n'\n";
    for name in ["post-merge", "post-checkout"] {
        std::fs::write(hooks.join(name), sentinel)?;
    }
    let result = project.run(&["team", "init", "fixture-team"]);
    assert!(result.success, "{}", result.combined_output());
    for name in ["post-merge", "post-checkout"] {
        assert_eq!(std::fs::read(hooks.join(name))?, sentinel);
    }
    project.close_checked();
    Ok(())
}

#[cfg(unix)]
#[test]
fn team_initialization_warns_without_installing_shared_worktree_hooks() -> anyhow::Result<()> {
    let repository = tempfile::tempdir()?;
    let project = common::TestProject::new();
    let git = |args: &[&str]| -> anyhow::Result<()> {
        let output = std::process::Command::new("git")
            .current_dir(repository.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    git(&["init", "--quiet", "--template="])?;
    git(&["config", "user.name", "OMG regression"])?;
    git(&["config", "user.email", "test@example.invalid"])?;
    git(&[
        "commit",
        "--quiet",
        "--allow-empty",
        "-m",
        "Initial fixture",
    ])?;
    git(&[
        "worktree",
        "add",
        "--detach",
        project.path().to_str().unwrap(),
    ])?;

    let result = project.run_with_env(&["team", "init", "fixture-team"], &[("RUST_LOG", "warn")]);
    assert!(result.success, "{}", result.combined_output());
    assert!(result.stdout.contains("Team workspace initialized!"));
    assert!(result.stderr.contains("Skipping team Git hooks"));
    assert!(project.path().join(".omg/team.toml").is_file());
    assert!(project.path().join(".omg/team-status.json").is_file());
    assert!(!repository.path().join(".git/hooks").exists());
    project.close_checked();
    repository.close()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn team_initialization_recovers_from_status_and_hook_obstructions() -> anyhow::Result<()> {
    for block_status in [true, false] {
        let project = common::TestProject::new();
        let root = project.path();
        let git = common::fixture_git_command(root)
            .args(["init", "--quiet", "--template="])
            .output()?;
        assert!(git.status.success(), "{git:?}");

        let hooks = root.join(".git/hooks");
        let config = root.join(".omg/team.toml");
        let status = root.join(".omg/team-status.json");
        if block_status {
            std::fs::create_dir_all(&status)?;
        } else {
            std::fs::write(&hooks, b"existing hooks obstruction")?;
        }

        let args = ["team", "init", "fixture-team"];
        let failed = project.run(&args);
        assert_eq!(failed.exit_code, 1, "{}", failed.combined_output());
        assert!(!config.exists());
        assert!(!hooks.join("post-merge").exists());
        assert!(!hooks.join("post-checkout").exists());
        if block_status {
            assert!(status.is_dir());
            assert!(!hooks.exists());
            std::fs::remove_dir(&status)?;
        } else {
            assert!(!root.join(".omg").exists());
            assert_eq!(std::fs::read(&hooks)?, b"existing hooks obstruction");
            std::fs::remove_file(&hooks)?;
        }

        let retry = project.run(&args);
        assert!(retry.success, "{}", retry.combined_output());
        assert!(config.is_file() && status.is_file());
        assert!(hooks.join("post-merge").is_file());
        assert!(hooks.join("post-checkout").is_file());
        project.close_checked();
    }
    Ok(())
}

#[cfg(all(unix, feature = "arch"))]
#[test]
fn team_auto_push_commits_only_the_lockfile_in_a_git_workspace() -> anyhow::Result<()> {
    let project = common::TestProject::new();
    let root = project.path();
    let git = |args: &[&str]| -> anyhow::Result<Vec<u8>> {
        let output = common::fixture_git_command(root).args(args).output()?;
        anyhow::ensure!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output.stdout)
    };
    git(&["init", "--quiet", "--template="])?;
    git(&["config", "user.name", "OMG regression"])?;
    git(&["config", "user.email", "test@example.invalid"])?;
    git(&["config", "commit.gpgsign", "false"])?;
    git(&["config", "core.hooksPath", ".git/hooks"])?;
    git(&[
        "commit",
        "--quiet",
        "--allow-empty",
        "-m",
        "Initial fixture",
    ])?;

    let init = project.run(&["team", "init", "fixture-team"]);
    assert!(init.success, "{}", init.combined_output());
    let path = root.join(".omg/team.toml");
    let mut config: omg_lib::core::env::team::TeamConfig =
        toml::from_str(&std::fs::read_to_string(&path)?)?;
    config.auto_push = true;
    std::fs::write(path, toml::to_string(&config)?)?;
    std::fs::write(root.join("unrelated"), b"keep staged")?;
    git(&["add", "--", "unrelated"])?;
    let staged = git(&["ls-files", "--stage", "--", "unrelated"])?;

    let result = project.run_with_env(
        &["team", "push"],
        &[
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ],
    );
    assert!(result.success, "{}", result.combined_output());
    assert_eq!(
        git(&["show", "--format=", "--name-only", "HEAD"])?,
        b"omg.lock\n"
    );
    assert_eq!(git(&["ls-files", "--stage", "--", "unrelated"])?, staged);
    assert_eq!(std::fs::read(root.join("unrelated"))?, b"keep staged");
    project.close_checked();
    Ok(())
}

#[cfg(feature = "license")]
#[test]
fn account_corruption_is_reported_without_disclosing_or_modifying_credentials() -> anyhow::Result<()>
{
    let project = common::TestProject::new();
    let path = project.data_dir.path().join("license.json");
    let bytes =
        br#"{"key":"fixture","tier":"free","validated_at":"private-token-fixture","features":[]}"#;
    std::fs::write(&path, bytes)?;
    let export = project.path().join("account-export.json");
    std::fs::write(&export, b"keep")?;
    for args in [
        &["account", "status"][..],
        &["privacy", "export", "--output", "account-export.json"],
    ] {
        let result = project.run_with_env(args, &[("NO_COLOR", "1"), ("RUST_LOG", "warn")]);
        let output = result.combined_output();
        assert!(!result.success, "{output}");
        assert!(
            output.contains("Malformed dashboard account file"),
            "{output}"
        );
        assert!(!output.contains("private-token-fixture"));
        assert!(!output.contains("Not linked"));
        assert_eq!(std::fs::read(&path)?, bytes);
        assert_eq!(std::fs::read(&export)?, b"keep");
    }
    project.close_checked();
    Ok(())
}

#[cfg(all(feature = "license", unix))]
#[test]
fn account_rejects_symlinks_and_unlinks_dangling_entries() -> anyhow::Result<()> {
    let project = common::TestProject::new();
    let path = project.data_dir.path().join("license.json");
    let target = project.path().join("outside");
    std::fs::write(&target, b"keep")?;
    std::os::unix::fs::symlink(&target, &path)?;
    let result = project.run(&["account", "status"]);
    assert!(!result.success);
    assert!(result.combined_output().contains("not a regular file"));
    assert_eq!(std::fs::read(&target)?, b"keep");
    std::fs::remove_file(&target)?;
    for _ in 0..2 {
        let result = project.run(&["account", "unlink"]);
        assert!(result.success, "{}", result.combined_output());
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .expect_err("removed")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }
    let result = project.run(&["account", "status"]);
    assert!(result.success, "{}", result.combined_output());
    assert!(result.stdout.contains("Not linked"));
    project.close_checked();
    Ok(())
}

#[cfg(feature = "license")]
fn account_expiry_output_fixture(expiry: &str) -> anyhow::Result<String> {
    let project = common::TestProject::new();
    let path = project.data_dir.path().join("license.json");
    let bytes = serde_json::to_vec(&json!({
        "key": "private-account-fixture-key",
        "tier": "free",
        "features": [],
        "customer": null,
        "expires_at": expiry,
        "validated_at": 0,
        "token": null,
        "machine_id": null
    }))?;
    std::fs::write(&path, &bytes)?;
    let result = project.run_with_env(&["account", "status"], &[("NO_COLOR", "1")]);
    let after = std::fs::read(path)?;
    project.close_checked();
    assert_eq!(after, bytes, "account status must preserve stored metadata");
    assert!(result.success, "{}", result.combined_output());
    assert!(result.stdout.contains("Stored token is invalid or expired"));
    let status_lines: Vec<_> = result
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Status:"))
        .collect();
    assert_eq!(
        status_lines,
        ["Status: Stored token is invalid or expired"],
        "{}",
        result.combined_output()
    );
    assert!(!result.stdout.contains("private-account-fixture-key"));
    Ok(result.stdout)
}

#[cfg(feature = "license")]
#[test]
fn account_status_neutralizes_stored_expiry_terminal_controls() -> anyhow::Result<()> {
    let output = account_expiry_output_fixture("\u{1b}]52;c;fixture\u{7}expiry\u{1b}[31m\u{202e}")?;
    assert!(output.contains("Stored expiry:"), "{output:?}");
    for forbidden in ['\u{1b}', '\u{7}', '\u{202e}'] {
        assert!(
            !output.contains(forbidden),
            "unsafe account output: {output:?}"
        );
    }
    Ok(())
}

#[cfg(feature = "license")]
#[test]
fn account_status_preserves_normal_expiry_text_and_storage() -> anyhow::Result<()> {
    let output = account_expiry_output_fixture("2030-01-01")?;
    assert!(output.contains("Stored expiry: 2030-01-01"), "{output}");
    Ok(())
}

fn audit_output_entry() -> omg_lib::core::security::audit::AuditEntry {
    use omg_lib::core::security::audit::{AuditEntry, AuditEventType, AuditSeverity};
    AuditEntry {
        id: "fixture-entry".into(),
        timestamp: "2030-01-01T00:00:00Z".into(),
        event_type: AuditEventType::SecurityAudit,
        severity: AuditSeverity::Info,
        user: "fixture-user".into(),
        resource: "normal-resource".into(),
        description: "normal-description".into(),
        metadata: None,
        prev_hash: "genesis".into(),
        hash_version: 1,
        hash: None,
    }
}

fn audit_output_project(
    entry: &omg_lib::core::security::audit::AuditEntry,
) -> anyhow::Result<(common::TestProject, std::path::PathBuf, Vec<u8>)> {
    let project = common::TestProject::new();
    let path = project.data_dir.path().join("audit/audit.jsonl");
    std::fs::create_dir_all(path.parent().unwrap())?;
    let mut bytes = serde_json::to_vec(entry)?;
    bytes.push(b'\n');
    std::fs::write(&path, &bytes)?;
    Ok((project, path, bytes))
}

fn audit_log_output_fixture(field: &str) -> anyhow::Result<()> {
    let mut entry = audit_output_entry();
    let hostile = "\u{1b}]52;c;fixture\u{7}visible\u{1b}[31m\nforged\u{202e}";
    match field {
        "timestamp" => entry.timestamp = hostile.into(),
        "description" => entry.description = hostile.into(),
        "resource" => entry.resource = hostile.into(),
        _ => panic!("unknown fixture field"),
    }
    entry.hash = Some(entry.compute_hash());
    let (project, path, before) = audit_output_project(&entry)?;
    let result = project.run(&["audit", "log"]);
    let after = std::fs::read(path)?;
    project.close_checked();
    assert_eq!(
        after, before,
        "display must preserve hash-bearing audit bytes"
    );
    assert!(result.success, "{}", result.combined_output());
    assert!(result.stdout.contains("visible"), "{:?}", result.stdout);
    for forbidden in ['\u{1b}', '\u{7}', '\u{202e}'] {
        assert!(
            !result.stdout.contains(forbidden),
            "unsafe {field}: {:?}",
            result.stdout
        );
    }
    assert!(!result.stdout.contains("\nforged"), "{:?}", result.stdout);
    Ok(())
}

#[test]
fn audit_log_display_neutralizes_timestamp_controls() -> anyhow::Result<()> {
    audit_log_output_fixture("timestamp")
}

#[test]
fn audit_log_display_neutralizes_description_controls() -> anyhow::Result<()> {
    audit_log_output_fixture("description")
}

#[test]
fn audit_log_display_neutralizes_resource_controls() -> anyhow::Result<()> {
    audit_log_output_fixture("resource")
}

#[test]
fn audit_verify_display_neutralizes_invalid_entry_id() -> anyhow::Result<()> {
    let mut entry = audit_output_entry();
    entry.id = "\u{1b}]52;c;fixture\u{7}Invalid\u{1b}[31m\nforged\u{2066}".into();
    entry.hash = Some("incorrect-hash".into());
    let (project, path, before) = audit_output_project(&entry)?;
    let result = project.run(&["audit", "verify"]);
    let after = std::fs::read(path)?;
    project.close_checked();
    assert_eq!(after, before);
    assert!(!result.success, "bad hash must remain an integrity failure");
    assert!(result.stdout.contains("Audit log integrity FAILED"));
    assert!(result.stdout.contains("First Invalid:"));
    for forbidden in ['\u{1b}', '\u{7}', '\u{2066}'] {
        assert!(
            !result.stdout.contains(forbidden),
            "unsafe ID: {:?}",
            result.stdout
        );
    }
    assert!(!result.stdout.contains("\nforged"), "{:?}", result.stdout);
    Ok(())
}

#[test]
fn audit_exports_preserve_raw_evidence_fields_and_source() -> anyhow::Result<()> {
    let mut entry = audit_output_entry();
    let raw = "\u{1b}]52;c;fixture\u{7}raw\u{1b}[31m\nsecond-line";
    entry.timestamp = raw.into();
    entry.description = raw.into();
    entry.resource = raw.into();
    entry.hash = Some(entry.compute_hash());
    let (project, path, before) = audit_output_project(&entry)?;
    for format in ["json", "csv"] {
        let output = project.path().join(format!("evidence.{format}"));
        let result = project.run(&["audit", "log", "--export", output.to_str().unwrap()]);
        assert!(result.success, "{}", result.combined_output());
        let bytes = std::fs::read(output)?;
        if format == "json" {
            let exported: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(exported, json!([entry]));
        } else {
            let mut reader = csv::Reader::from_reader(bytes.as_slice());
            let rows = reader.records().collect::<Result<Vec<_>, _>>()?;
            assert_eq!(rows.len(), 1);
            for index in [0, 3, 4] {
                assert_eq!(rows[0].get(index), Some(raw));
            }
        }
        assert_eq!(std::fs::read(&path)?, before);
    }
    project.close_checked();
    Ok(())
}

#[cfg(unix)]
fn eol_fixture(command: &[&str], version: Option<&str>) -> anyhow::Result<common::CommandResult> {
    let project = common::TestProject::new();
    if let Some(version) = version {
        let versions = project.data_dir.path().join("versions/node");
        let version_dir = versions.join(version);
        std::fs::create_dir_all(version_dir.join("bin"))?;
        std::fs::write(
            version_dir.join(".omg-install-complete"),
            format!("{version}\n"),
        )?;
        std::os::unix::fs::symlink(version, versions.join("current"))?;
    }
    let result = project.run(command);
    project.close_checked();
    Ok(result)
}

#[cfg(unix)]
#[test]
fn doctor_eol_unknown_cycle_does_not_claim_supported() -> anyhow::Result<()> {
    let result = eol_fixture(&["doctor", "--eol"], Some("99.1.0"))?;
    let output = result.combined_output();
    assert!(
        result.success,
        "unknown lifecycle is not proven EOL: {output}"
    );
    assert!(
        output.contains("node") && output.contains("99.1.0"),
        "{output}"
    );
    assert!(output.contains("Support data unavailable"), "{output}");
    assert!(
        !output.contains("All detected runtimes are within support period"),
        "{output}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_eol_empty_inventory_has_no_support_verdict() -> anyhow::Result<()> {
    let result = eol_fixture(&["doctor", "--eol"], None)?;
    let output = result.combined_output();
    assert!(result.success, "{output}");
    assert!(
        output.contains("No managed runtimes were detected"),
        "{output}"
    );
    assert!(
        !output.contains("All detected runtimes are within support period"),
        "{output}"
    );
    assert!(!output.contains("Support data unavailable"), "{output}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_eol_known_expired_cycle_remains_an_issue() -> anyhow::Result<()> {
    let result = eol_fixture(&["doctor", "--eol"], Some("16.1.0"))?;
    let output = result.combined_output();
    assert!(!result.success, "{output}");
    assert!(output.contains("EOL since 2023-09-11"), "{output}");
    assert!(!output.contains("Support data unavailable"), "{output}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_eol_unknown_cycle_has_no_support_verdict() -> anyhow::Result<()> {
    let result = eol_fixture(&["audit", "eol"], Some("99.1.0"))?;
    let output = result.combined_output();
    assert!(result.success, "{output}");
    assert!(
        output.contains("node v99.1.0 - Support data unavailable"),
        "{output}"
    );
    assert!(
        !output.contains("All runtimes are within support period"),
        "{output}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_eol_empty_inventory_has_no_support_verdict() -> anyhow::Result<()> {
    let result = eol_fixture(&["audit", "eol"], None)?;
    let output = result.combined_output();
    assert!(result.success, "{output}");
    assert!(
        output.contains("No managed runtimes were detected"),
        "{output}"
    );
    assert!(
        !output.contains("All runtimes are within support period"),
        "{output}"
    );
    Ok(())
}

#[test]
fn daemon_request_inventory_matches_every_compiled_variant() {
    use omg_lib::daemon::protocol::{PROTOCOL_VERSION, Request, encode_frame, split_frame};
    use std::collections::BTreeSet;

    // Generate the exhaustive match and witnesses from the same list. A new
    // variant cannot be acknowledged in the match while omitted from witnesses.
    macro_rules! request_inventory {
        ($($variant:ident { $($field:ident: $value:expr),* $(,)? }),+ $(,)?) => {{
            fn identity(request: &Request) -> &'static str {
                match request {
                    $(Request::$variant { .. } => concat!("ipc:", stringify!($variant))),+
                }
            }
            let requests = [$(Request::$variant { $($field: $value),* }),+];
            let mut identities = BTreeSet::new();
            for (index, request) in requests.iter().enumerate() {
                assert_eq!(request.id(), index as u64 + 1);
                let encoded = encode_frame(request).unwrap();
                let (version, payload) = split_frame(&encoded).unwrap();
                assert_eq!(version, PROTOCOL_VERSION);
                let decoded: Request = bitcode::deserialize(payload).unwrap();
                assert_eq!(serde_json::to_value(&decoded).unwrap(), serde_json::to_value(request).unwrap());
                assert!(identities.insert(identity(request).to_owned()));
            }
            identities
        }};
    }

    let observed = request_inventory! {
        Search { id: 1, query: "literal -- query".into(), limit: Some(0) },
        Info { id: 2, package: "fixture-package".into() },
        Status { id: 3 },
        Explicit { id: 4 },
        ExplicitCount { id: 5 },
        SecurityAudit { id: 6 },
        Ping { id: 7 },
        CacheStats { id: 8 },
        CacheClear { id: 9 },
        RefreshIndex { id: 10 },
        Metrics { id: 11 },
        Suggest { id: 12, query: "package".into(), limit: None },
        DebianSearch { id: 13, query: "two words".into(), limit: Some(17) },
        Health { id: 14 },
        ListUpdates { id: 15 },
        StatusMetadata { id: 16 },
    };
    let manifest: Value = serde_json::from_str(include_str!("contracts/manifest.json")).unwrap();
    let declared: BTreeSet<_> = manifest["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str().filter(|id| id.starts_with("ipc:")))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        observed, declared,
        "daemon request inventory requires review"
    );
}

fn command<'a>(document: &'a Value, path: &str) -> &'a Value {
    document["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == path)
        .expect("canonical command")
}

fn argument<'a>(command: &'a Value, id: &str) -> &'a Value {
    command["arguments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .expect("canonical argument")
}

fn fixture() -> Command {
    Command::new("fixture")
        .version("1.2.3")
        .arg(
            Arg::new("verbose")
                .short('v')
                .global(true)
                .action(ArgAction::Count),
        )
        .subcommand(
            Command::new("hidden")
                .hide(true)
                .alias("secret")
                .visible_alias("h")
                .arg(Arg::new("input").required(true))
                .arg(
                    Arg::new("mode")
                        .short('m')
                        .short_alias('M')
                        .long("mode")
                        .alias("style")
                        .value_parser([
                            clap::builder::PossibleValue::new("safe").alias("s"),
                            clap::builder::PossibleValue::new("fast").hide(true),
                        ])
                        .default_value("safe"),
                )
                .arg(Arg::new("left").long("left").action(ArgAction::SetTrue))
                .arg(Arg::new("right").long("right").action(ArgAction::SetTrue))
                .group(ArgGroup::new("side").args(["left", "right"]).required(true)),
        )
}

#[test]
fn surface_includes_hidden_aliases_globals_defaults_and_generated_arguments() {
    let document = cli_surface::surface(fixture());
    let root = command(&document, "fixture");
    assert_eq!(argument(root, "help")["action"], "Help");
    assert_eq!(argument(root, "version")["action"], "Version");
    let hidden = command(&document, "fixture hidden");
    assert_eq!(hidden["hidden"], true);
    assert_eq!(hidden["aliases"], json!(["h", "secret"]));
    assert_eq!(argument(hidden, "verbose")["global"], true);
    assert_eq!(argument(hidden, "input")["index"], 1);
    assert_eq!(argument(hidden, "input")["required"], true);
    let mode = argument(hidden, "mode");
    assert_eq!(mode["short"], "m");
    assert_eq!(mode["short_aliases"], json!(["M"]));
    assert_eq!(mode["long_aliases"], json!(["style"]));
    assert_eq!(mode["defaults"], json!(["safe"]));
    assert_eq!(
        mode["possible_values"],
        json!([
            {"name":"fast", "aliases":[], "hidden":true},
            {"name":"safe", "aliases":["s"], "hidden":false},
        ])
    );
    let group = hidden["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "side")
        .unwrap();
    assert_eq!(group["required"], true);
    assert_eq!(group["multiple"], false);
    assert_eq!(group["arguments"], json!(["left", "right"]));
}

#[test]
fn surface_is_stable_across_declaration_order() {
    let make = |reverse| {
        let children = if reverse {
            vec![Command::new("b"), Command::new("a")]
        } else {
            vec![Command::new("a"), Command::new("b")]
        };
        Command::new("fixture").subcommands(children)
    };
    assert_eq!(
        cli_surface::surface(make(false)),
        cli_surface::surface(make(true))
    );
}

#[test]
#[should_panic(expected = "duplicate argument")]
fn duplicate_argument_id_cannot_overwrite_evidence() {
    let _ = cli_surface::surface(
        Command::new("fixture")
            .arg(Arg::new("duplicate").long("one"))
            .arg(Arg::new("duplicate").long("two")),
    );
}

#[test]
fn synthetic_constraints_have_exact_parser_oracles() {
    let matches = fixture()
        .try_get_matches_from(["fixture", "secret", "payload", "-M", "s", "--left", "-vv"])
        .unwrap();
    let child = matches.subcommand_matches("hidden").unwrap();
    assert_eq!(child.get_one::<String>("input").unwrap(), "payload");
    // A String parser preserves the accepted alias; ValueEnum parsers may normalize it.
    assert_eq!(child.get_one::<String>("mode").unwrap(), "s");
    assert_eq!(child.get_count("verbose"), 2);
    for (args, error) in [
        (
            vec!["fixture", "h", "payload"],
            ErrorKind::MissingRequiredArgument,
        ),
        (
            vec!["fixture", "h", "payload", "--left", "--right"],
            ErrorKind::ArgumentConflict,
        ),
        (
            vec!["fixture", "h", "payload", "--left", "--mode", "unknown"],
            ErrorKind::InvalidValue,
        ),
    ] {
        assert_eq!(
            fixture().try_get_matches_from(args).unwrap_err().kind(),
            error
        );
    }
}

#[test]
fn export_omg_surface() {
    let document = cli_surface::surface(Cli::command());
    assert_eq!(document["schema_version"], 1);
    assert_eq!(
        argument(command(&document, "omg search"), "limit")["defaults"],
        json!(["15"])
    );
    assert_eq!(
        argument(command(&document, "omg update"), "aur_only")["conflicts"],
        json!(["fast", "turbo"])
    );
    assert_eq!(
        document["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == "omg account"),
        cfg!(feature = "license")
    );
    cli_surface::write_artifact("omg", document);
}

#[cfg(not(unix))]
#[test]
fn export_omgd_unavailable() {
    cli_surface::write_artifact(
        "omgd",
        json!({
            "schema_version": 1, "binary": "omgd", "available": false,
            "reason": "daemon requires Unix", "commands": [],
        }),
    );
}

#[test]
fn omg_search_aliases_options_and_boundary_values_round_trip() {
    for name in ["search", "s"] {
        for limit in [0, 1, usize::MAX] {
            for option in ["--limit", "-l"] {
                let value = limit.to_string();
                let parsed =
                    Cli::try_parse_from(["omg", name, "-vv", "--json", option, &value, "--", "-V"])
                        .unwrap();
                assert_eq!(parsed.verbose, 2);
                assert!(parsed.json);
                match parsed.command {
                    Commands::Search {
                        query,
                        limit: actual,
                        ..
                    } => {
                        assert_eq!(query, "-V");
                        assert_eq!(actual, limit);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }
        }
    }
    for args in [
        vec!["omg", "search", "pkg", "--limit", "no"],
        vec!["omg", "search", "pkg", "--limit", "18446744073709551616"],
    ] {
        assert_eq!(
            Cli::try_parse_from(args).unwrap_err().kind(),
            ErrorKind::ValueValidation
        );
    }
    assert_eq!(
        Cli::try_parse_from(["omg", "search", "pkg", "-l", "1", "-l", "2"])
            .unwrap_err()
            .kind(),
        ErrorKind::ArgumentConflict
    );
}

#[test]
fn omg_conflicts_and_forwarding_do_not_change_argument_meaning() {
    for flag in ["--fast", "--turbo"] {
        assert_eq!(
            Cli::try_parse_from(["omg", "update", "--aur-only", flag])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
    }
    let parsed =
        Cli::try_parse_from(["omg", "run", "build", "--", "--watch", "--", "two words"]).unwrap();
    match parsed.command {
        Commands::Run {
            task, args, watch, ..
        } => {
            assert_eq!(task, "build");
            assert!(!watch);
            assert_eq!(args, ["--watch", "--", "two words"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }
}
