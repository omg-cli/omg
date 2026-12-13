use std::fs::File;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use super::super::open_owned_file;
use super::super::pty::{
    drain_interrupted_coordinator, execute_logged, open_transport_pty, register_file,
};
use super::fixtures::{
    FixtureGroup, PendingFixtureGroup, fixture_success, private_directory, transport_runtime,
};

#[tokio::test]
async fn real_pty_master_disconnect_preserves_cleanup() {
    let owner = private_directory();
    let (master, slave) = open_transport_pty(None).expect("private PTY pair");
    let program =
        crate::core::privilege::root_controlled_program_path("setsid").expect("system setsid");
    let mut child = Command::new(program)
        .args(["--ctty", "--fork", "--wait"])
        .arg(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::terminal_disconnect_fixture",
            "--nocapture",
        ])
        .env("OMG_OMARCHY_DISCONNECT_FIXTURE", owner.path())
        .stdin(Stdio::from(slave))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("private controlling-terminal fixture");
    let mut group = FixtureGroup(None);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(value) = std::fs::read_to_string(owner.path().join("ready"))
                && let Ok(pid) = value.parse()
            {
                group.0 = Some(nix::unistd::Pid::from_raw(pid));
                break;
            }
            assert!(
                child.try_wait().expect("fixture status").is_none(),
                "disconnect fixture exited before readiness"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("private controlling terminal is ready");
    drop(master);
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("disconnected fixture exits")
        .expect("fixture exit status");
    fixture_success(&output, format_args!("disconnected fixture failed: "))
        .expect("owned fixture must succeed");
    assert_eq!(
        std::fs::read(owner.path().join("complete")).expect("cleanup receipt survives hangup"),
        b"cleaned"
    );
    group.0 = None;
}

async fn terminal_read_failure_coordinator(
    shell: impl AsRef<std::ffi::OsStr>,
    ready: &std::path::Path,
    armed: &std::path::Path,
    release: &std::path::Path,
    complete: &std::path::Path,
) -> Result<tokio::process::Child> {
    let mut coordinator = Command::new(shell);
    coordinator.args([
            "-c",
            "trap '' TERM; while test ! -f \"$1.armed\"; do sleep 0.01; done; printf ready > \"$1\"; while test ! -f \"$2\"; do sleep 0.01; done; printf cleaned > \"$3\"",
            "fixture",
        ]);
    coordinator.args([ready.as_os_str(), release.as_os_str(), complete.as_os_str()]);
    coordinator
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    let coordinator = coordinator.spawn()?;
    tokio::time::timeout_at(
        tokio::time::Instant::now() + Duration::from_secs(3),
        async {
            let mut released_child = false;
            while !ready.is_file() {
                tokio::task::yield_now().await;
                if !released_child {
                    std::fs::write(armed, b"armed").expect("release fixture readiness gate");
                    released_child = true;
                }
            }
        },
    )
    .await
    .context("owned coordinator must register its signal handling")?;
    Ok(coordinator)
}

#[tokio::test]
async fn terminal_read_failure_reaps_owned_coordinator_before_returning() -> Result<()> {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;

    let owner = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let listener = std::os::unix::net::UnixListener::bind(owner.path().join("read-error"))?;
    listener.set_nonblocking(true)?;
    let peer = std::os::unix::net::UnixStream::connect(owner.path().join("read-error"))?;
    peer.set_nonblocking(true)?;
    let mut peer = tokio::net::UnixStream::from_std(peer)?;
    let descriptor: OwnedFd = listener.into();
    let master = register_file(File::from(descriptor))?;
    let ready = owner.path().join("ready");
    let armed = ready.with_extension("armed");
    let release = owner.path().join("release");
    let complete = owner.path().join("complete");
    let shell = crate::core::privilege::root_controlled_program_path("sh")?;
    let mut coordinator =
        terminal_read_failure_coordinator(shell, &ready, &armed, &release, &complete).await?;
    let finish = tokio::spawn(async move {
        let reset = peer
            .read(&mut [0_u8; 1])
            .await
            .expect_err("failed terminal closes before reaping");
        assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
        std::fs::write(release, b"release")
    });
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let drain_result = tokio::time::timeout_at(
        drain_deadline,
        drain_interrupted_coordinator(&mut coordinator, master),
    );
    let drain_result = drain_result.await;
    let error = drain_result
        .context("terminal read failure must still reap the owned child")?
        .expect_err("listening socket cannot serve as terminal input");
    finish.await??;
    assert!(format!("{error:#}").contains("Cannot drain interrupted Omarchy terminal"));
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(nix::libc::EINVAL)
    );
    assert_eq!(std::fs::read(complete)?, b"cleaned");
    assert_eq!(
        coordinator.id(),
        None,
        "the owned coordinator has been reaped"
    );
    Ok(())
}

#[tokio::test]
async fn transcript_failure_drains_cleanup_before_returning_original_error() {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    fn assert_send<T: Send>(future: T) -> T {
        future
    }
    let owner = private_directory();
    let lock = open_owned_file(&owner.path().join("lock")).expect("private transport lock");
    lock.try_lock().expect("private transport lease");
    let log = File::from(
        memfd_create(
            "omg-test-transcript",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .expect("private sealable transcript"),
    );
    let seal = log.try_clone().expect("private transcript sealing handle");
    let trigger = tokio::spawn({
        let root = owner.path().to_owned();
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !root.join("ready").is_file() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("inner signal handler ready");
            fcntl_add_seals(&seal, SealFlags::WRITE).expect("inject real transcript EPERM");
            std::fs::write(root.join("sealed"), b"sealed").expect("release private output");
        }
    });
    let executable = std::env::current_exe().expect("test executable");
    let env = crate::core::privilege::root_controlled_program_path("env").expect("system env");
    let assignment = format!(
        "OMG_OMARCHY_TRANSCRIPT_ERROR_FIXTURE={}",
        owner.path().display()
    );
    let arguments = [
        assignment.as_str(),
        executable.to_str().expect("test executable path"),
        "--exact",
        "cli::packages::update::omarchy::tests::transcript_error_cleanup_fixture",
        "--nocapture",
    ];
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        assert_send(execute_logged(
            &env,
            &arguments,
            &lock,
            &log,
            &transport_runtime(),
        )),
    )
    .await
    .expect("transcript failure must drain and reap inner cleanup");
    trigger.await.expect("private transcript failure trigger");
    let error = result.expect_err("retain the original transcript failure");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(nix::libc::EPERM),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read(owner.path().join("complete")).expect("cleanup completed before return"),
        b"cleaned"
    );
}

#[tokio::test]
async fn outer_transport_waits_for_inner_cleanup() {
    let owner = private_directory();
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::transport_outer_cleanup_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE", owner.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("isolated outer cancellation is bounded")
    .expect("outer fixture runs");
    fixture_success(
        &output,
        format_args!("outer transport abandoned inner cleanup: "),
    )
    .expect("owned fixture must succeed");
}

#[tokio::test]
async fn outer_terminal_disconnect_waits_for_inner_cleanup() {
    let owner = private_directory();
    let mut cleanup = PendingFixtureGroup(Some(owner.path().to_owned()));
    let (master, slave) = open_transport_pty(None).expect("private outer terminal");
    let launcher = crate::core::privilege::root_controlled_program_path("setsid")
        .expect("system session launcher");
    let mut child = Command::new(launcher)
        .args(["--ctty", "--"])
        .arg(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::transport_outer_cleanup_fixture",
            "--nocapture",
        ])
        .env("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE", owner.path())
        .env("OMG_OMARCHY_OUTER_DISCONNECT_FIXTURE", "1")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("isolated outer controlling terminal");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !owner.path().join("ready").is_file() {
            assert!(
                child.try_wait().expect("outer status").is_none(),
                "outer exited before terminal disconnect"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("inner ready before physical outer hangup");
    drop(master);
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("physical outer disconnect completes")
        .expect("outer disconnect status");
    fixture_success(
        &output,
        format_args!("outer terminal hangup abandoned inner cleanup: "),
    )
    .expect("owned fixture must succeed");
    assert_eq!(
        std::fs::read(owner.path().join("complete"))
            .expect("inner cleanup complete before outer exit"),
        b"cleaned"
    );
    let transcript =
        std::fs::read_to_string(owner.path().join("log")).expect("complete native transcript");
    assert!(
        transcript.starts_with("OMG Omarchy update started\n"),
        "{transcript}"
    );
    assert!(
        transcript.contains("\nOMG Omarchy update finished: "),
        "{transcript}"
    );
    cleanup.0 = None;
}

#[tokio::test]
async fn real_pty_hangup_reaches_cleanup() {
    let owner = private_directory();
    let lock = open_owned_file(&owner.path().join("lock")).expect("private PTY lock");
    lock.try_lock().expect("private PTY lease");
    let log = open_owned_file(&owner.path().join("log")).expect("private PTY log");
    let executable = std::env::current_exe().expect("test executable");
    let program = crate::core::privilege::root_controlled_program_path("env").expect("system env");
    execute_logged(
        &program,
        &[
            "OMG_OMARCHY_HANGUP_FIXTURE=1",
            executable.to_str().expect("test path"),
            "--exact",
            "cli::packages::update::omarchy::tests::hangup_fixture",
            "--nocapture",
        ],
        &lock,
        &log,
        &transport_runtime(),
    )
    .await
    .expect("PTY hangup fixture completes graceful cleanup");
    let transcript = std::fs::read_to_string(owner.path().join("log")).expect("PTY transcript");
    assert!(transcript.contains("1 passed"), "{transcript}");
}
