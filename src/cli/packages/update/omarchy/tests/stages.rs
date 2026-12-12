use std::process::Stdio;
use std::time::Duration;

use anyhow::Result;
use tokio::process::Command;

use super::super::pty::interrupt_coordinator;
use super::super::{Commands, OmarchyRuntime};
use super::fixtures::{
    FixtureGroup, fixture_ready, fixture_success, private_directory, transport_runtime,
};

#[tokio::test]
async fn authorization_worker_failure_does_not_prevent_cleanup_or_reuse() {
    let mut commands = Commands::new(false, transport_runtime());
    let worker = tokio::spawn(async { panic!("isolated authorization worker failure") });
    tokio::time::timeout(Duration::from_secs(5), async {
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker failure is observable before cleanup");
    commands.authorization = Some(worker);
    commands
        .cleanup()
        .await
        .expect("panicked worker is released");
    commands
        .cleanup()
        .await
        .expect("cleanup remains idempotent");
    let shell = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    assert!(
        commands
            .run_program(&shell, &["-c", "exit 0"])
            .await
            .expect("next inert stage can run after worker failure")
            .success()
    );
    assert!(commands.authorization.is_none());
}

#[tokio::test]
async fn auto_reaped_stage_preserves_wait_and_cleanup_errors() {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::auto_reaped_stage_wait_error_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_AUTOREAP_FIXTURE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("isolated auto-reaping fixture finishes within its deadline")
    .expect("isolated auto-reaping fixture status");
    fixture_success(&output, format_args!("auto-reaping fixture failed: "))
        .expect("owned fixture must succeed");
}

#[tokio::test]
async fn concurrent_stage_rejection_preserves_the_owned_child() {
    let owner = private_directory();
    let shell = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let mut commands = Commands::new(false, transport_runtime());
    let mut first = Command::new(&shell);
    first
        .args(["-c", "exec sleep 30"])
        .process_group(0)
        .kill_on_drop(true);
    commands.start(&mut first).await.expect("owned inert stage");
    let pid = commands
        .active
        .as_ref()
        .and_then(tokio::process::Child::id)
        .expect("owned active child");
    let marker = owner.path().join("unexpected-second-stage");
    let error = commands
        .run_program(
            &shell,
            &[
                "-c",
                "printf unexpected > \"$1\"",
                "fixture",
                marker.to_str().expect("marker path"),
            ],
        )
        .await
        .expect_err("overlapping stage must be refused");
    assert!(error.to_string().contains("already running"));
    assert!(!marker.exists(), "the rejected stage must never execute");
    assert_eq!(
        commands.active.as_ref().and_then(tokio::process::Child::id),
        Some(pid)
    );
    commands
        .cleanup()
        .await
        .expect("original child still belongs to cleanup");
    assert_eq!(
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid")),
            None
        ),
        Err(nix::errno::Errno::ESRCH)
    );
}

#[tokio::test]
async fn reaped_coordinator_and_stage_cleanup_are_idempotent() {
    let program = crate::core::privilege::root_controlled_program_path("true").unwrap();
    let mut child = Command::new(program).kill_on_drop(true).spawn().unwrap();
    assert!(child.wait().await.unwrap().success());
    assert!(child.id().is_none());
    interrupt_coordinator(&child).expect("reaped coordinator needs no signal");
    let mut commands = Commands::new(false, transport_runtime());
    commands.active = Some(child);
    commands
        .stop_active()
        .await
        .expect("reap already completed stage");
    assert!(commands.active.is_none());
    commands.stop_active().await.expect("repeat empty cleanup");
}

#[tokio::test]
async fn private_commands_preserve_status_and_cancelled_children_are_reaped() {
    let mut commands = Commands::new(false, transport_runtime());
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    assert_eq!(
        commands
            .run_program(&program, &["-c", "exit 7"])
            .await
            .expect("inert child")
            .code(),
        Some(7)
    );
    assert!(commands.active.is_none());
    let owner = private_directory();
    let ready = owner.path().join("ready");
    let script = "printf ready > \"$1\"; exec sleep 30";
    let arguments = [
        "-c",
        script,
        "omg-fixture",
        ready.to_str().expect("fixture path"),
    ];
    let mut operation = Box::pin(commands.run_program(&program, &arguments));
    let started = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !ready.is_file() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("owned child started");
    };
    fixture_ready(
        &mut operation,
        started,
        "owned child finished before cancellation",
    )
    .await
    .expect("fixture must reach readiness");
    drop(operation);
    let pid = commands
        .active
        .as_ref()
        .and_then(tokio::process::Child::id)
        .expect("owned active child");
    commands
        .stop_active()
        .await
        .expect("stop and reap cancellation");
    assert!(commands.active.is_none());
    assert_eq!(
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid")),
            None
        ),
        Err(nix::errno::Errno::ESRCH)
    );
    commands.cleanup().await.expect("idempotent cleanup");
    assert!(
        commands
            .run_program(&owner.path().join("absent"), &[])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cancellation_terminates_surviving_descendants() {
    let owner = private_directory();
    let ready = owner.path().join("descendant");
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let mut commands = Commands::new(false, transport_runtime());
    let arguments = [
        "-c",
        r#"sh -c 'trap "" TERM; printf %s "$$" > "$1"; exec sleep 30' fixture "$1" & wait"#,
        "fixture",
        ready.to_str().expect("private descendant path"),
    ];
    let mut operation = Box::pin(commands.run_program(&program, &arguments));
    fixture_ready(
        &mut operation,
        async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while std::fs::read_to_string(&ready)
                    .unwrap_or_default()
                    .is_empty()
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("descendant installed its TERM handler");
        },
        "stage ended before cancellation",
    )
    .await
    .expect("fixture must reach readiness");
    drop(operation);
    let leader = commands
        .active
        .as_ref()
        .and_then(tokio::process::Child::id)
        .expect("owned leader");
    let mut cleanup = FixtureGroup(Some(nix::unistd::Pid::from_raw(
        i32::try_from(leader).expect("leader PID"),
    )));
    let descendant: i32 = std::fs::read_to_string(&ready)
        .expect("descendant identity")
        .parse()
        .expect("descendant PID");
    let running = tokio::sync::Notify::new();
    let mut stopped = Box::pin(async {
        while std::fs::read_to_string(format!("/proc/{descendant}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(')')
                .is_some_and(|(_, fields)| !fields.trim_start().starts_with('Z'))
        }) {
            running.notify_one();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    fixture_ready(
        &mut stopped,
        running.notified(),
        "descendant stopped before cleanup could be tested",
    )
    .await
    .expect("a live descendant must be observed before cancellation");
    commands
        .cleanup()
        .await
        .expect("cancel complete stage group");
    tokio::time::timeout(Duration::from_secs(5), stopped)
        .await
        .expect("TERM-ignoring stage descendant must stop after cleanup");
    cleanup.0 = None;
}

#[tokio::test]
async fn stalled_development_fetch_releases_the_stage_for_cleanup() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let runtime = OmarchyRuntime {
        root: directory.path().to_path_buf(),
        migration_state: directory.path().join("markers"),
    };
    let shell = crate::core::privilege::root_controlled_program_path("sh")?;
    let mut commands = Commands::new(false, runtime);
    let early = commands
        .run_development_checkout(
            &shell,
            &["-c", "exit 7"],
            directory.path().to_path_buf(),
            Duration::from_secs(2),
        )
        .await?;
    assert_eq!(early.code(), Some(7));
    let error = commands
        .run_development_checkout(
            &shell,
            &["-c", "exec /usr/bin/sleep 1"],
            directory.path().to_path_buf(),
            Duration::from_millis(50),
        )
        .await
        .expect_err("a stalled development helper must fail the update");
    assert!(
        error
            .to_string()
            .contains("Omarchy dev checkout update timed out")
    );
    assert!(
        commands
            .run_program(&shell, &["-c", "exit 0"])
            .await?
            .success()
    );
    Ok(())
}
