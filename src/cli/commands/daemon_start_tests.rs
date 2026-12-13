use super::daemon::{
    daemon_start_result, detach_daemon_process, foreground_exit_result, resolve_omgd_path_from,
    run_daemon_foreground,
};
use anyhow::anyhow;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn daemon_path_prefers_the_sibling_binary() {
    let sibling = PathBuf::from("/opt/omg/bin/omgd");
    let resolved = resolve_omgd_path_from(Some(sibling.clone()), || {
        Err(anyhow!("trusted lookup must not run"))
    })
    .expect("sibling path");
    assert_eq!(resolved, sibling);
}

#[test]
fn daemon_path_fails_closed_when_no_trusted_binary_exists() {
    let error = resolve_omgd_path_from(None, || Err(anyhow!("no trusted omgd")))
        .expect_err("ambient PATH must not be used as a fallback");
    assert!(error.to_string().contains("no trusted omgd"));
}

#[test]
fn daemon_child_starts_in_its_own_process_group() {
    let directory = tempfile::tempdir().expect("tempdir");
    let output = directory.path().join("process-group");
    let mut command = std::process::Command::new("sh");
    command
        .args([
            "-c",
            "printf '%s %s' \"$$\" \"$(ps -o pgid= -p $$ | tr -d ' ')\" > \"$OMG_TEST_OUTPUT\"",
        ])
        .env("OMG_TEST_OUTPUT", &output);
    detach_daemon_process(&mut command);

    let status = command.status().expect("spawn process-group probe");
    assert!(status.success());
    let result = std::fs::read_to_string(output).expect("read process-group probe");
    let fields = result.split_whitespace().collect::<Vec<_>>();
    assert_eq!(fields.len(), 2, "unexpected probe output: {result:?}");
    assert_eq!(
        fields[0], fields[1],
        "child PID must equal its process group"
    );
}

#[test]
fn foreground_success_is_ok() {
    use std::os::unix::process::ExitStatusExt as _;

    let status = std::process::ExitStatus::from_raw(0);
    assert!(foreground_exit_result(status).is_ok());
}

#[test]
fn foreground_child_failure_is_an_error_not_silent_success() {
    let mut command = Command::new("sh");
    command.args(["-c", "exit 23"]);
    let result = run_daemon_foreground(&mut command);
    assert!(
        result.is_err(),
        "a foreground daemon that exits nonzero must fail the CLI"
    );
    let error = result.unwrap_err().to_string();
    assert!(
        error.contains("daemon exited") && error.contains("23"),
        "error must name the daemon exit: {error}"
    );
}

#[test]
fn foreground_signal_termination_is_an_error() {
    let mut command = Command::new("sh");
    command.args(["-c", "kill -TERM $$"]);
    let error = run_daemon_foreground(&mut command)
        .expect_err("a terminated child must not report success")
        .to_string();
    assert!(
        error.contains("daemon exited") && error.contains("signal"),
        "{error}"
    );
}

#[test]
fn foreground_spawn_failure_is_an_error() {
    let mut command = Command::new("/nonexistent/omgd-should-not-exist");
    let result = run_daemon_foreground(&mut command);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Failed to start daemon"),
        "spawn failure must surface the clear daemon-start error"
    );
}

#[test]
fn spawn_failure_returns_err() {
    let result = daemon_start_result(Err("omgd not found".to_string()), false, false);
    assert!(
        result.is_err(),
        "failed daemon spawn must be a CLI error so the process exits non-zero"
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Failed to start daemon: omgd not found"),
        "original spawn error must be preserved"
    );
}

#[test]
fn not_ready_returns_err() {
    let result = daemon_start_result(Ok(()), false, true);
    assert!(
        result.is_err(),
        "a daemon that never becomes ready must be a CLI error"
    );
    assert!(
        result.unwrap_err().to_string().contains("not responding"),
        "not-ready error must describe the failure"
    );
}

#[test]
fn socket_missing_returns_err() {
    let result = daemon_start_result(Ok(()), false, false);
    assert!(
        result.is_err(),
        "a daemon that never creates its socket must be a CLI error"
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("socket not created"),
        "missing-socket error must describe the failure"
    );
}

#[test]
fn ready_returns_ok() {
    assert!(
        daemon_start_result(Ok(()), true, true).is_ok(),
        "a ready daemon is a successful start"
    );
}
