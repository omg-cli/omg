use std::fs::File;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use tokio::process::Command;

use super::super::open_owned_file;
use super::super::pty::{
    drain_completed_coordinator, execute_logged, open_transport_pty, read_pty, register_file,
    write_pty,
};
use super::fixtures::{
    finish_fixture_prompt, fixture_success, private_directory, transport_runtime,
};

#[tokio::test]
async fn already_closed_input_forwards_eof_to_the_owned_coordinator() {
    let owner = private_directory();
    let output = tokio::time::timeout(
        Duration::from_secs(8),
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
            .env("OMG_OMARCHY_MISSING_STDIN_FIXTURE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("absent input fixture stays bounded")
    .expect("absent input fixture output");
    fixture_success(&output, format_args!("closed-input fixture failed: "))
        .expect("owned fixture must succeed");
}

#[tokio::test]
async fn partial_prompt_is_visible_before_the_terminal_requires_input() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let owner = private_directory();
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
            "--nocapture",
        ])
        .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = child.stdout.take().context("fixture stdout")?;
    let mut observed = Vec::new();
    let prompt = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buffer = [0_u8; 256];
        loop {
            let count = output.read(&mut buffer).await?;
            anyhow::ensure!(count > 0, "fixture closed output before its prompt");
            observed.extend_from_slice(&buffer[..count]);
            anyhow::ensure!(
                observed.len() <= 16 * 1024,
                "fixture output exceeded budget"
            );
            if observed.ends_with(b"Enter value: ") {
                return Ok::<_, anyhow::Error>(());
            }
        }
    })
    .await;
    finish_fixture_prompt(&mut child, prompt, &observed).await?;
    child
        .stdin
        .take()
        .context("fixture stdin")?
        .write_all(b"literal; $(not-a-command) \\tail\n")
        .await?;
    tokio::time::timeout(Duration::from_secs(5), output.read_to_end(&mut observed))
        .await
        .context("fixture output did not close after its answer")??;
    let result = child.wait_with_output().await?;
    anyhow::ensure!(
        result.status.success(),
        "fixture rejected its literal answer"
    );
    assert!(
        String::from_utf8_lossy(&observed).contains("received:<literal; $(not-a-command) \\tail>")
    );
    Ok(())
}

#[tokio::test]
async fn real_pipe_input_reaches_the_pty_without_shell_interpretation() {
    use tokio::io::AsyncWriteExt;
    let owner = private_directory();
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
            "--nocapture",
        ])
        .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("isolated pipe transport fixture");
    let mut input = child.stdin.take().expect("owned pipe input");
    input
        .write_all(b"literal; $(not-a-command) \\tail\n")
        .await
        .expect("write real pipe bytes");
    drop(input);
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("pipe EOF must not strand the coordinator")
        .expect("pipe fixture status");
    fixture_success(&output, format_args!("pipe fixture failed: "))
        .expect("owned fixture must succeed");
}

#[tokio::test]
async fn unsupported_socket_input_fails_before_launching_a_coordinator() {
    use std::os::fd::OwnedFd;
    let (input, _peer) = std::os::unix::net::UnixStream::pair().expect("private socket pair");
    let descriptor: OwnedFd = input.into();
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::terminal_input_socket_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_SOCKET_FIXTURE", "1")
            .stdin(Stdio::from(descriptor))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("socket rejection is bounded")
    .expect("socket fixture status");
    fixture_success(&output, format_args!("socket fixture failed: "))
        .expect("owned fixture must succeed");
}

#[tokio::test]
async fn terminal_reader_recovers_from_stale_readiness() {
    use std::io::Write;
    use tokio::io::AsyncWriteExt;
    tokio::time::timeout(Duration::from_secs(3), async {
        let (socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        peer.write_all(b"old").unwrap();
        let reader = register_file(File::from(std::os::fd::OwnedFd::from(socket))).unwrap();
        reader.readable().await.unwrap().retain_ready();
        let mut old = [0_u8; 3];
        assert_eq!(nix::unistd::read(reader.get_ref(), &mut old).unwrap(), 3);
        assert_eq!(&old, b"old");
        let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
        let supply = tokio::spawn(async move { peer.write_all(b"new").await.unwrap() });
        let mut received = [0_u8; 3];
        assert_eq!(read_pty(&reader, &mut received).await.unwrap(), 3);
        assert_eq!(&received, b"new");
        supply.await.unwrap();
    })
    .await
    .expect("stale readability must clear and await new input");
}

#[tokio::test]
async fn terminal_writer_recovers_from_stale_readiness() {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(3), async {
        let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let writer = register_file(File::from(std::os::fd::OwnedFd::from(socket))).unwrap();
        writer.writable().await.unwrap().retain_ready();
        let mut queued = 0usize;
        let stopped = loop {
            match nix::unistd::write(writer.get_ref(), &[b'x'; 8192]) {
                Ok(count) => {
                    assert!(count > 0);
                    queued += count;
                    assert!(queued < 4 * 1024 * 1024, "private socket fill budget");
                }
                Err(error) => break error,
            }
        };
        assert_eq!(stopped, nix::errno::Errno::EAGAIN);
        let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
        let drain = tokio::spawn(async move {
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            received
        });
        assert_eq!(write_pty(&writer, b"!").await.unwrap(), 1);
        drop(writer);
        let received = drain.await.unwrap();
        assert_eq!(received.len(), queued + 1);
        assert_eq!(&received[..queued], vec![b'x'; queued]);
        assert_eq!(received.last(), Some(&b'!'));
    })
    .await
    .expect("stale writability must clear and resume after peer drain");
}

#[tokio::test]
async fn completed_coordinator_waits_for_terminal_eof() {
    use std::io::Write;
    struct ReapChild(std::process::Child);
    impl Drop for ReapChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let owner = private_directory();
    let transcript =
        open_owned_file(&owner.path().join("transcript")).expect("private pending-tail transcript");
    let (master, slave) = open_transport_pty(None).expect("private pending-tail PTY");
    let sleep =
        crate::core::privilege::root_controlled_program_path("sleep").expect("system sleeper");
    let mut unrelated = ReapChild(
        std::process::Command::new(sleep)
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("owned unrelated child"),
    );
    fcntl(&master, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK))
        .expect("nonblocking pending-tail master");
    let master = register_file(master).expect("owned pending-tail master");
    let mut slave = slave;
    slave
        .write_all(b"before-")
        .expect("initial terminal output");
    let pending_output = async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        slave.write_all(b"after").expect("pending terminal tail");
        drop(slave);
    };
    let mut terminal = Vec::new();
    let (drained, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            drain_completed_coordinator(&master, &transcript, &mut terminal),
            pending_output
        )
    })
    .await
    .expect("terminal tail reaches EOF without hanging");
    drained.expect("complete terminal stream");
    assert!(
        unrelated
            .0
            .try_wait()
            .expect("unrelated child state")
            .is_none(),
        "terminal EOF must not depend on unrelated child termination"
    );
    assert_eq!(
        std::fs::read(owner.path().join("transcript")).expect("pending-tail transcript"),
        b"before-after",
        "completion must include output pending before terminal EOF"
    );
    assert_eq!(terminal, b"before-after");
}

#[tokio::test]
async fn completed_coordinator_preserves_all_pty_tail_bytes() {
    let owner = private_directory();
    let transcript = open_owned_file(&owner.path().join("transcript")).expect("private transcript");
    let program =
        crate::core::privilege::root_controlled_program_path("printf").expect("system printf");
    let payload = "x".repeat(257);
    let mut terminal = Vec::with_capacity(payload.len());
    for attempt in 0..2000 {
        let (master, slave) = open_transport_pty(None).expect("private tail PTY");
        fcntl(&master, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK))
            .expect("nonblocking tail master");
        let master = register_file(master).expect("owned tail master");
        transcript.set_len(0).expect("reset private transcript");
        use std::io::{Seek, SeekFrom};
        let mut transcript = &transcript;
        transcript
            .seek(SeekFrom::Start(0))
            .expect("reset transcript position");
        let mut command = std::process::Command::new(&program);
        command
            .arg("%s")
            .arg(&payload)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::from(slave));
        let mut child = command.spawn().expect("private tail writer");
        drop(command);
        assert!(child.wait().expect("tail writer reap").success());
        terminal.clear();
        drain_completed_coordinator(&master, transcript, &mut terminal)
            .await
            .expect("drain exited coordinator output");
        assert_eq!(
            std::fs::read(owner.path().join("transcript")).expect("tail transcript"),
            payload.as_bytes(),
            "all child bytes must survive reap on attempt {attempt}"
        );
        assert_eq!(
            terminal,
            payload.as_bytes(),
            "all child bytes must reach the terminal on attempt {attempt}"
        );
    }
}

#[tokio::test]
async fn real_pty_transcript_preserves_literal_arguments_and_child_failure() {
    let owner = private_directory();
    let lock = open_owned_file(&owner.path().join("lock")).expect("private transcript lock");
    lock.try_lock().expect("transcript ownership");
    let log = open_owned_file(&owner.path().join("log")).expect("private transcript file");
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let literal = "value; $(printf must-not-execute) 'quoted'";
    execute_logged(
        &program,
        &[
            "-c",
            "test -t 1 && printf '%s\\n' \"$1\"",
            "fixture",
            literal,
        ],
        &lock,
        &log,
        &transport_runtime(),
    )
    .await
    .expect("inert PTY child");
    let text =
        std::fs::read_to_string(owner.path().join("log")).expect("real current-run transcript");
    assert!(text.contains(literal), "{text}");
    assert!(
        FdFlag::from_bits_truncate(fcntl(&lock, FcntlArg::F_GETFD).expect("restored lock flags"))
            .contains(FdFlag::FD_CLOEXEC)
    );
    log.set_len(0).expect("new private transcript");
    let error = execute_logged(
        &program,
        &["-c", "printf failed-stage; exit 7"],
        &lock,
        &log,
        &transport_runtime(),
    )
    .await
    .expect_err("failed PTY command");
    assert!(error.to_string().contains("did not complete"));
    assert!(
        std::fs::read_to_string(owner.path().join("log"))
            .expect("failed-stage transcript")
            .contains("failed-stage")
    );
}

#[tokio::test]
async fn real_pty_stages_restore_foreground_on_completion_and_cancellation() {
    let owner = private_directory();
    let lock = open_owned_file(&owner.path().join("lock")).expect("PTY fixture lock");
    lock.try_lock().expect("PTY fixture lease");
    let log = open_owned_file(&owner.path().join("log")).expect("PTY fixture transcript");
    let executable = std::env::current_exe().expect("test executable");
    let program = crate::core::privilege::root_controlled_program_path("env").expect("system env");
    execute_logged(
        &program,
        &[
            "OMG_OMARCHY_FOREGROUND_FIXTURE=1",
            executable.to_str().expect("test executable path"),
            "--exact",
            "cli::packages::update::omarchy::tests::foreground_fixture",
            "--nocapture",
        ],
        &lock,
        &log,
        &transport_runtime(),
    )
    .await
    .expect("inert foreground PTY workflow");
    let transcript =
        std::fs::read_to_string(owner.path().join("log")).expect("foreground transcript");
    assert!(transcript.contains("1 passed"), "{transcript}");
}

#[cfg(target_os = "linux")]
#[test]
fn atomic_transport_pty_retains_terminal_attributes() {
    let (_source_master, source) = open_transport_pty(None).expect("initial private terminal");
    let mut saved = nix::sys::termios::tcgetattr(&source).expect("original terminal settings");
    saved
        .local_flags
        .remove(nix::sys::termios::LocalFlags::ECHO);
    let (master, slave) = open_transport_pty(Some(&saved)).expect("configured private terminal");
    for file in [&master, &slave] {
        assert!(
            FdFlag::from_bits_truncate(
                fcntl(file, FcntlArg::F_GETFD).expect("terminal descriptor flags")
            )
            .contains(FdFlag::FD_CLOEXEC),
            "terminal starts close-on-exec"
        );
    }
    assert_eq!(
        nix::sys::termios::tcgetattr(&slave).expect("configured terminal attributes"),
        saved,
        "new slave receives saved terminal settings"
    );
}
