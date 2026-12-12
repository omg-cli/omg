use std::fs::File;
use std::os::fd::AsRawFd;
use std::process::Stdio;
use std::time::Duration;

use nix::fcntl::{FcntlArg, fcntl};
use tokio::process::Command;

use super::super::pty::{
    execute_logged, interrupt_coordinator, open_transport_pty, terminal_input,
};
use super::super::{
    Commands, OmarchyRuntime, TERMINATION_GRACE, foreground_group, inherited_lock, open_owned_file,
};
use super::coordination::observe_coordination_descriptors;
use super::fixtures::{FixtureGroup, fixture_success, private_directory, transport_runtime};

// Only the private x86-64 fixture thread receives these kernel fault filters.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn deny_fixture_syscall_argument(syscall: nix::libc::c_long, argument: usize, value: u32) {
    use nix::libc::{seccomp_data, sock_filter, sock_fprog};
    assert!(argument < 6);
    // Linux classic BPF: load a word, compare a constant, return an action.
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    // Linux audit.h: ELF machine 62, 64-bit and little-endian ABI flags.
    const X86_64_AUDIT_ARCH: u32 = 0xc000_003e;
    let instruction = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let argument_offset = std::mem::offset_of!(seccomp_data, args) + argument * 8;
    let mut filter = [
        instruction(
            LOAD,
            0,
            0,
            u32::try_from(std::mem::offset_of!(seccomp_data, arch)).unwrap(),
        ),
        instruction(EQUAL, 0, 5, X86_64_AUDIT_ARCH),
        instruction(
            LOAD,
            0,
            0,
            u32::try_from(std::mem::offset_of!(seccomp_data, nr)).unwrap(),
        ),
        instruction(EQUAL, 0, 3, u32::try_from(syscall).unwrap()),
        instruction(LOAD, 0, 0, u32::try_from(argument_offset).unwrap()),
        instruction(EQUAL, 0, 1, value),
        instruction(
            RETURN,
            0,
            0,
            nix::libc::SECCOMP_RET_ERRNO | u32::try_from(nix::libc::EPERM).unwrap(),
        ),
        instruction(RETURN, 0, 0, nix::libc::SECCOMP_RET_ALLOW),
    ];
    let program = sock_fprog {
        len: u16::try_from(filter.len()).unwrap(),
        filter: filter.as_mut_ptr(),
    };
    nix::sys::prctl::set_no_new_privs().unwrap();
    // SAFETY: program and every instruction remain valid for prctl, which
    // copies them. This runs only in a disposable child fixture thread.
    #[expect(
        unsafe_code,
        reason = "install a kernel fault in the owned fixture only"
    )]
    let result = unsafe {
        nix::libc::prctl(
            nix::libc::PR_SET_SECCOMP,
            nix::libc::SECCOMP_MODE_FILTER,
            &raw const program,
        )
    };
    assert_eq!(result, 0, "private seccomp fault installation");
}

pub(super) async fn run_case(case: &str) {
    use nix::libc;
    use std::sync::{Arc, Barrier, atomic::AtomicBool};
    let _tracing = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    let owner = private_directory();
    match case {
        "empty-runtime" => {
            assert_eq!(
                std::env::var_os("OMARCHY_PATH"),
                Some(std::ffi::OsString::new())
            );
            let error = OmarchyRuntime::discover()
                .expect_err("empty runtime hint is rejected before helper discovery");
            assert!(error.to_string().contains("OMARCHY_PATH must be non-empty"));
        }
        "runtime-unset" | "runtime-unset-invalid-state" => {
            assert!(std::env::var_os("OMARCHY_PATH").is_none());
            let discovered = OmarchyRuntime::discover();
            if case == "runtime-unset-invalid-state" {
                assert!(
                    discovered
                        .as_ref()
                        .expect_err("empty migration state must be rejected")
                        .to_string()
                        .contains("OMARCHY_MIGRATION_STATE must be non-empty")
                );
            }
            assert!(discovered.as_ref().err().is_none_or(|error| {
                !error.to_string().contains("OMARCHY_PATH must be non-empty")
            }));
        }
        "stage-grace" => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
            let mut child = Command::new(shell)
                    .args([
                        "-c",
                        "trap '' TERM; read -r gate && test \"$gate\" = ready || exit 1; printf ready; sleep 30",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .process_group(0)
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
            let mut gate = child.stdin.take().expect("private readiness input");
            let mut readiness = child.stdout.take().expect("private readiness output");
            let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
            let mut cleanup = FixtureGroup(Some(pid));
            let mut commands = Commands::new(false, transport_runtime());
            commands.active = Some(child);
            tokio::time::timeout(Duration::from_secs(3), async {
                gate.write_all(b"ready\n").await.unwrap();
                let mut reply = [0; 5];
                readiness.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ready");
            })
            .await
            .expect("TERM-ignore handler installed before cleanup");
            let start = std::time::Instant::now();
            commands.stop_active().await.unwrap();
            assert!(start.elapsed() >= TERMINATION_GRACE);
            assert!(commands.active.is_none());
            assert_eq!(
                nix::sys::signal::kill(pid, None),
                Err(nix::errno::Errno::ESRCH)
            );
            cleanup.0 = None;
        }
        "lock-probe-denied" | "lock-probe-release-denied" => {
            let probe = open_owned_file(&owner.path().join("probe")).unwrap();
            let operation = if case == "lock-probe-denied" {
                libc::LOCK_EX | libc::LOCK_NB
            } else {
                libc::LOCK_UN
            };
            deny_fixture_syscall_argument(libc::SYS_flock, 1, u32::try_from(operation).unwrap());
            let error = inherited_lock(probe.as_raw_fd(), &owner.path().join("probe"))
                .expect_err("kernel lock denial must propagate through inherited handoff");
            let expected = if case == "lock-probe-denied" {
                "Cannot verify the inherited Omarchy lock"
            } else {
                "Cannot release the Omarchy lock probe"
            };
            assert!(error.to_string().contains(expected));
            assert!(format!("{error:#}").contains("Operation not permitted"));
        }
        "foreground-assignment" => {
            let before = foreground_group()
                .unwrap()
                .expect("private controlling terminal");
            let sleep = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
            let mut command = Command::new(sleep);
            command.arg("30").process_group(0).kill_on_drop(true);
            let mut commands = Commands::new(false, transport_runtime());
            deny_fixture_syscall_argument(
                libc::SYS_ioctl,
                1,
                u32::try_from(libc::TIOCSPGRP).unwrap(),
            );
            let error = commands
                .start(&mut command)
                .await
                .expect_err("foreground denied");
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EPERM)
            );
            assert!(commands.active.is_none());
            assert!(commands.foreground.is_none());
            assert_eq!(foreground_group().unwrap(), Some(before));
        }
        "foreground-detached" => {
            let mut commands = Commands::new(false, transport_runtime());
            commands.foreground = foreground_group().unwrap();
            assert!(commands.foreground.is_some());
            nix::unistd::dup2_stdin(File::open("/dev/null").unwrap()).unwrap();
            commands
                .restore_foreground()
                .expect("detached terminal is benign");
            assert!(commands.foreground.is_none());
        }
        "terminal-restore" => {
            let (_input, restoration) = terminal_input().unwrap();
            let restoration = restoration.expect("private terminal restoration guard");
            deny_fixture_syscall_argument(libc::SYS_ioctl, 1, u32::try_from(libc::TCSETS).unwrap());
            // glibc 2.42 and later use the termios2 ioctl ABI.
            deny_fixture_syscall_argument(
                libc::SYS_ioctl,
                1,
                u32::try_from(libc::TCSETS2).unwrap(),
            );
            assert_eq!(
                nix::sys::termios::tcsetattr(
                    &restoration.file,
                    nix::sys::termios::SetArg::TCSANOW,
                    &restoration.saved
                ),
                Err(nix::errno::Errno::EPERM)
            );
            drop(restoration);
        }
        "resize" | "transport-nonblocking" => {
            let before = nix::sys::termios::tcgetattr(std::io::stdin()).unwrap();
            let lock = open_owned_file(&owner.path().join("lock")).unwrap();
            let log = open_owned_file(&owner.path().join("log")).unwrap();
            let program = crate::core::privilege::root_controlled_program_path("true").unwrap();
            if case == "resize" {
                deny_fixture_syscall_argument(
                    libc::SYS_ioctl,
                    1,
                    u32::try_from(libc::TIOCSWINSZ).unwrap(),
                );
            } else {
                deny_fixture_syscall_argument(
                    libc::SYS_fcntl,
                    1,
                    u32::try_from(libc::F_SETFL).unwrap(),
                );
            }
            let error = execute_logged(&program, &[], &lock, &log, &transport_runtime())
                .await
                .expect_err("resize denied before spawn");
            assert!(error.to_string().contains("Operation not permitted"));
            assert_eq!(
                nix::sys::termios::tcgetattr(std::io::stdin()).unwrap(),
                before
            );
            assert_eq!(log.metadata().unwrap().len(), 0);
        }
        "descriptor-inspection" => {
            let file = Arc::new(open_owned_file(&owner.path().join("probe")).unwrap());
            deny_fixture_syscall_argument(
                libc::SYS_fcntl,
                1,
                u32::try_from(libc::F_GETFD).unwrap(),
            );
            let observed = observe_coordination_descriptors(
                &[Arc::clone(&file), Arc::clone(&file)],
                &Barrier::new(1),
                &AtomicBool::new(true),
                std::time::Instant::now(),
            );
            assert_eq!(
                observed.inspection_error,
                Some((0, nix::errno::Errno::EPERM))
            );
            assert_eq!(observed.inherited, [0, 0]);
            assert_eq!(observed.samples, 1);
            assert!(!observed.expired);
            assert!(fcntl(file.as_ref(), FcntlArg::F_GETFL).is_ok());
        }
        "coordinator-interrupt" | "stage-stop" => {
            let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
            let mut unrelated = Command::new(&program)
                .arg("30")
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut child = Command::new(program)
                .arg("0.2")
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = i32::try_from(child.id().unwrap()).unwrap();
            if case == "coordinator-interrupt" {
                deny_fixture_syscall_argument(
                    libc::SYS_kill,
                    1,
                    u32::try_from(libc::SIGTERM).unwrap(),
                );
                let error =
                    interrupt_coordinator(&child).expect_err("owned coordinator signal denied");
                assert_eq!(
                    error.downcast_ref::<nix::errno::Errno>(),
                    Some(&nix::errno::Errno::EPERM)
                );
                tokio::time::timeout(Duration::from_secs(3), child.wait())
                    .await
                    .unwrap()
                    .unwrap();
            } else {
                deny_fixture_syscall_argument(
                    libc::SYS_kill,
                    0,
                    u32::from_ne_bytes((-pid).to_ne_bytes()),
                );
                let mut commands = Commands::new(false, transport_runtime());
                commands.active = Some(child);
                tokio::time::timeout(Duration::from_secs(3), commands.stop_active())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(commands.active.is_none());
                assert_eq!(
                    nix::sys::wait::waitpid(
                        nix::unistd::Pid::from_raw(pid),
                        Some(nix::sys::wait::WaitPidFlag::WNOHANG)
                    ),
                    Err(nix::errno::Errno::ECHILD)
                );
            }
            assert!(unrelated.try_wait().unwrap().is_none());
            unrelated
                .kill()
                .await
                .expect("unrelated owned control remains manageable");
        }
        _ => {
            assert!(
                matches!(
                    case,
                    "transcript-write"
                        | "transcript-cleanup"
                        | "resize-during-update"
                        | "resize-forwarded"
                ),
                "unknown kernel fixture case"
            );
            let lock = open_owned_file(&owner.path().join("lock")).unwrap();
            let log = open_owned_file(&owner.path().join("log")).unwrap();
            let ready = owner.path().join("go");
            let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
            let sleep = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
            let stty = crate::core::privilege::root_controlled_program_path("stty").unwrap();
            let runtime = transport_runtime();
            let fault = async {
                while log.metadata().unwrap().len() == 0 {
                    tokio::task::yield_now().await;
                }
                if case == "resize-forwarded" {
                    rustix::termios::tcsetwinsize(
                        std::io::stdin(),
                        rustix::termios::Winsize {
                            ws_row: 37,
                            ws_col: 111,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        },
                    )
                    .unwrap();
                    nix::sys::signal::kill(
                        nix::unistd::getpid(),
                        nix::sys::signal::Signal::SIGWINCH,
                    )
                    .unwrap();
                } else if case == "resize-during-update" {
                    deny_fixture_syscall_argument(
                        libc::SYS_ioctl,
                        1,
                        u32::try_from(libc::TIOCSWINSZ).unwrap(),
                    );
                    nix::sys::signal::kill(
                        nix::unistd::getpid(),
                        nix::sys::signal::Signal::SIGWINCH,
                    )
                    .unwrap();
                } else {
                    deny_fixture_syscall_argument(
                        libc::SYS_write,
                        0,
                        u32::try_from(log.as_raw_fd()).unwrap(),
                    );
                }
                if case == "transcript-cleanup" {
                    deny_fixture_syscall_argument(
                        libc::SYS_kill,
                        1,
                        u32::try_from(libc::SIGTERM).unwrap(),
                    );
                }
                std::fs::write(&ready, b"ready").unwrap();
            };
            let script = if case == "resize-forwarded" {
                "until test -f \"$1\"; do \"$2\" 0.01; done; until test \"$(\"$3\" size)\" = '37 111'; do \"$2\" 0.01; done; printf resized"
            } else {
                "until test -f \"$1\"; do sleep 0.01; done; printf payload; sleep 1"
            };
            let arguments = [
                "-c",
                script,
                "fixture",
                ready.to_str().unwrap(),
                sleep.to_str().unwrap(),
                stty.to_str().unwrap(),
            ];
            let execution = execute_logged(&shell, &arguments, &lock, &log, &runtime);
            let ((), result) = tokio::join!(fault, execution);
            if case == "resize-forwarded" {
                result.expect("successful window forwarding completes the coordinator");
            } else {
                let error = result.expect_err("private transcript write denied");
                if case == "transcript-cleanup" {
                    assert!(format!("{error:#}").contains("Transport cleanup failed"));
                } else {
                    assert!(!format!("{error:#}").contains("Transport cleanup failed"));
                }
            }
            let transcript = std::fs::read_to_string(owner.path().join("log")).unwrap();
            if matches!(case, "resize-during-update" | "resize-forwarded") {
                if case == "resize-forwarded" {
                    assert!(transcript.contains("resized"));
                }
                assert!(transcript.starts_with("OMG Omarchy update started\n"));
                assert!(transcript.contains("OMG Omarchy update finished:"));
            } else {
                assert_eq!(transcript, "OMG Omarchy update started\n");
            }
        }
    }
    println!("kernel boundary verified: {case}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn kernel_failures_preserve_owned_cleanup_and_diagnostics() {
    let launcher = crate::core::privilege::root_controlled_program_path("setsid").unwrap();
    for (case, diagnostic) in [
        ("empty-runtime", None),
        ("runtime-unset", None),
        ("runtime-unset-invalid-state", None),
        ("resize-forwarded", None),
        ("stage-grace", None),
        ("lock-probe-denied", None),
        ("lock-probe-release-denied", None),
        ("transport-nonblocking", None),
        ("resize-during-update", None),
        ("foreground-assignment", None),
        ("foreground-detached", Some("Update terminal detached")),
        (
            "terminal-restore",
            Some("Cannot restore update terminal settings"),
        ),
        ("resize", None),
        ("descriptor-inspection", None),
        ("coordinator-interrupt", None),
        (
            "stage-stop",
            Some("Unable to kill owned Omarchy stage group"),
        ),
        (
            "transcript-write",
            Some("Cannot finish interrupted update transcript"),
        ),
        ("transcript-cleanup", None),
    ] {
        let (master, slave) = open_transport_pty(None).unwrap();
        let mut command = Command::new(&launcher);
        if case.starts_with("runtime-unset") {
            command.env_remove("OMARCHY_PATH");
        } else {
            command.env("OMARCHY_PATH", "");
        }
        if case == "runtime-unset-invalid-state" {
            command.env("OMARCHY_MIGRATION_STATE", "");
        }
        let deadline = if case == "stage-grace" {
            TERMINATION_GRACE + Duration::from_secs(3)
        } else {
            Duration::from_secs(10)
        };
        let output = tokio::time::timeout(
            deadline,
            command
                .args(["--ctty", "--"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::kernel_boundary_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_KERNEL_BOUNDARY_FIXTURE", case)
                .stdin(Stdio::from(slave))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("kernel fixture deadline")
        .expect("owned kernel fixture runs");
        drop(master);
        fixture_success(&output, format_args!("kernel boundary {case}: "))
            .expect("owned fixture must succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stdout.contains(&format!("kernel boundary verified: {case}")),
            "{stdout}"
        );
        if let Some(diagnostic) = diagnostic {
            assert!(
                stdout.contains(diagnostic) || stderr.contains(diagnostic),
                "{case}: {stdout}{stderr}"
            );
        }
    }
}
