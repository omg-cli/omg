//! Child processes and the coverage workflow select these entry points by exact test path.
//! Keep them here when adding or moving domain-specific tests.

mod coordination;
mod fixtures;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kernel;
mod lifecycle;
mod migration_inventory;
mod native_migrations;
mod reboot;
mod runtime;
mod stages;
mod terminal_io;
mod transport_cleanup;

use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use tokio::process::Command;

use self::fixtures::{FixtureOutput, fixture_ready, private_directory, transport_runtime};
use super::migrations::{migration_digest, remove_shipped_media_launchers};
use super::pty::{Interruptions, execute_logged, interrupt, terminal_input};
use super::{
    Commands, DescriptorOperation, LOCK_FD, LOG_FD, OmarchyRuntime, contain_inherited_transport,
    descriptor_control, foreground_group, open_owned_file, set_descriptor_inheritance,
    transport_descriptor, transport_inheritance_action,
};
use crate::package_managers::arch::NativeOmarchyOperation;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn kernel_boundary_fixture() {
    let Some(case) = std::env::var_os("OMG_OMARCHY_KERNEL_BOUNDARY_FIXTURE") else {
        return;
    };
    let case = case.to_str().expect("known kernel fixture case");
    kernel::run_case(case).await;
}

#[tokio::test]
async fn nested_omarchy_commands_use_the_selected_runtime() -> Result<()> {
    if crate::core::testing::run_isolated_test(
        "cli::packages::update::omarchy::tests::nested_omarchy_commands_use_the_selected_runtime",
    ) {
        return Ok(());
    }
    let directory = private_directory();
    let bin = directory.path().join("bin");
    std::fs::create_dir(&bin)?;
    let helper = bin.join("omarchy-fixture-nested");
    let script = "#!/bin/bash\n[[ \"$OMARCHY_PATH/bin/omarchy-fixture-nested\" == \"$0\" ]]\n";
    std::fs::write(&helper, script)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))?;
    let shell = crate::core::privilege::root_controlled_program_path("bash")?;
    let mut commands = Commands::new(
        false,
        OmarchyRuntime {
            root: directory.path().to_owned(),
            migration_state: directory.path().join("markers"),
        },
    );
    let status = commands
        .run_program(
            &shell,
            &["--noprofile", "--norc", "-c", "omarchy-fixture-nested"],
        )
        .await?;
    assert!(
        status.success(),
        "nested helper was not found in the selected runtime: {status}"
    );
    Ok(())
}

#[test]
fn standard_migration_fixture() {
    if std::env::var_os("OMG_OMARCHY_MIGRATION_FIXTURE").is_none() {
        return;
    }
    assert_eq!(
        crate::config::Settings::load()
            .expect("private standard settings")
            .aur
            .security_profile,
        crate::config::AurSecurityProfile::Standard
    );
    let runtime = OmarchyRuntime {
        root: PathBuf::from(std::env::var_os("OMARCHY_PATH").expect("private migration root")),
        migration_state: PathBuf::from(
            std::env::var_os("OMARCHY_MIGRATION_STATE").expect("private migration state"),
        ),
    };
    let error = runtime
        .check_pending_migrations()
        .expect_err("Standard must refuse a known external AUR helper");
    assert!(
        error.to_string().contains("external package helper"),
        "{error:#}"
    );
}

#[tokio::test]
async fn checkout_migration_fixture() {
    let Some(root) = std::env::var_os("OMG_OMARCHY_CHECKOUT_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let runtime = OmarchyRuntime {
        root: PathBuf::from(std::env::var_os("OMARCHY_PATH").expect("private checkout root")),
        migration_state: PathBuf::from(
            std::env::var_os("OMARCHY_MIGRATION_STATE").expect("private checkout state"),
        ),
    };
    let commands = Commands::new(false, runtime);
    if let Ok(variable) = std::env::var("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE") {
        let error = commands
            .runtime
            .check_pending_migrations()
            .expect_err("explicitly empty migration paths must fail preflight");
        let diagnostic = error.to_string();
        assert!(
            diagnostic.contains(&variable) && diagnostic.contains("non-empty"),
            "{error:#}"
        );
        assert!(
            !root.join("executed").exists(),
            "invalid migration paths must not execute checkout programs"
        );
        return;
    }
    commands
        .runtime
        .check_pending_migrations()
        .expect("user checkout migration data must pass preflight");
    std::fs::write(
        root.join("migrations/0002.sh"),
        "omarchy-pkg-aur-add brave-origin-bin\n",
    )
    .expect("inert external helper migration");
    let error = commands
        .runtime
        .check_pending_migrations()
        .expect_err("user checkout must still refuse external AUR migrations");
    assert!(
        error.to_string().contains("external package helper"),
        "{error:#}"
    );
    assert!(
        !root.join("executed").exists(),
        "migration preflight must not execute checkout programs"
    );
}

#[test]
fn media_launcher_cleanup_reports_a_matching_launcher_it_cannot_remove() -> Result<()> {
    const TEST: &str = "cli::packages::update::omarchy::tests::media_launcher_cleanup_reports_a_matching_launcher_it_cannot_remove";
    if crate::config::Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    use std::os::unix::fs::PermissionsExt;

    let owner = private_directory();
    let applications = owner.path().join("applications");
    std::fs::create_dir(&applications)?;
    let launcher = applications.join("imv.desktop");
    let shipped = "vendor image viewer\n";
    std::fs::write(&launcher, shipped)?;
    let digest = hex::encode(migration_digest(shipped));
    std::fs::set_permissions(&applications, std::fs::Permissions::from_mode(0o500))?;
    let result = remove_shipped_media_launchers(&applications, &[&digest]);
    std::fs::set_permissions(&applications, std::fs::Permissions::from_mode(0o700))?;

    let error = result.expect_err("the read-only directory must prevent removing the launcher");
    assert_eq!(
        error.to_string(),
        "Cannot remove the old Omarchy launcher imv.desktop"
    );
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::PermissionDenied)
    );
    assert_eq!(std::fs::read_to_string(launcher)?, shipped);
    Ok(())
}

#[test]
fn native_package_stage_refuses_malformed_security_policy_before_launch() -> Result<()> {
    const TEST: &str = "cli::packages::update::omarchy::tests::native_package_stage_refuses_malformed_security_policy_before_launch";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }

    let owner = private_directory();
    let policy = "require_pgp = 'not-a-boolean'\n";
    std::fs::write(owner.path().join("policy.toml"), policy).expect("write invalid policy fixture");
    let runtime = OmarchyRuntime {
        root: owner.path().to_path_buf(),
        migration_state: owner.path().join("markers"),
    };
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut commands = Commands::new(false, runtime);
    let result = temp_env::with_var("OMG_CONFIG_DIR", Some(owner.path()), || {
        executor.block_on(commands.run_native_package(NativeOmarchyOperation::InstallMediaViewer))
    });
    let error = result.expect_err("malformed policy must refuse the native package stage");
    assert!(
        error
            .downcast_ref::<crate::core::security::policy::PolicyError>()
            .is_some()
    );
    assert!(
        commands.active.is_none(),
        "no subprocess may launch before policy admission"
    );
    Ok(())
}

#[tokio::test]
async fn auto_reaped_stage_wait_error_fixture() {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

    if std::env::var_os("OMG_OMARCHY_AUTOREAP_FIXTURE").is_none() {
        return;
    }
    let owner = private_directory();
    let marker = owner.path().join("stage-pid");
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let primer = crate::core::privilege::root_controlled_program_path("true").expect("system true");
    assert!(
        Command::new(primer)
            .status()
            .await
            .expect("prime and reap Tokio's process driver")
            .success()
    );

    // SAFETY: this exact-test subprocess has reaped its sole child before
    // changing SIGCHLD. No parent test process changes signal disposition.
    // Keeping Tokio's registered handler lets its signal reaper wake while
    // SA_NOCLDWAIT makes the kernel reap the next inert child automatically.
    #[expect(
        unsafe_code,
        reason = "isolated child exercises real kernel auto-reaping"
    )]
    let previous = unsafe {
        let previous = sigaction(
            Signal::SIGCHLD,
            &SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty()),
        )
        .expect("save isolated fixture SIGCHLD disposition");
        let autoreap = SigAction::new(
            previous.handler(),
            previous.flags() | SaFlags::SA_NOCLDWAIT,
            previous.mask(),
        );
        sigaction(Signal::SIGCHLD, &autoreap).expect("enable kernel auto-reaping");
        previous
    };
    let mut commands = Commands::new(false, transport_runtime());
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        commands.run_program(
            &program,
            &[
                "-c",
                "printf '%s\\n' \"$$\" > \"$1\"",
                "fixture",
                marker.to_str().expect("private stage marker path"),
            ],
        ),
    )
    .await;
    // SAFETY: previous is the disposition saved in this same isolated
    // process; the owned inert child has exited or remains owned by cleanup.
    #[expect(unsafe_code, reason = "restore isolated fixture SIGCHLD disposition")]
    let restored = unsafe { sigaction(Signal::SIGCHLD, &previous) };
    let cleanup = commands.cleanup().await;

    restored.expect("restore fixture signal disposition before assertions");
    cleanup.expect("cleanup remains reusable after auto-reaping");
    let error = result
        .expect("auto-reaped stage reports its wait failure promptly")
        .expect_err("the kernel already reaped the stage");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .expect("actual OS wait failure")
            .raw_os_error(),
        Some(nix::libc::ECHILD),
        "{error:#}"
    );
    let pid: i32 = std::fs::read_to_string(&marker)
        .expect("real stage wrote its own PID")
        .trim()
        .parse()
        .expect("owned inert stage PID");
    assert_eq!(
        nix::sys::wait::waitpid(
            nix::unistd::Pid::from_raw(pid),
            Some(nix::sys::wait::WaitPidFlag::WNOHANG)
        ),
        Err(nix::errno::Errno::ECHILD),
        "kernel auto-reaping left no waitable stage"
    );
    // waitpid can report ECHILD before the kernel detaches an auto-reaped PID.
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        let mut pid_visible = true;
        while pid_visible {
            poll.tick().await;
            pid_visible = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None)
                != Err(nix::errno::Errno::ESRCH);
        }
    })
    .await
    .expect("the inert stage no longer exists");
    assert!(
        commands.active.is_none(),
        "cleanup released child ownership"
    );
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains(&format!("Failed to wait for {}", program.display())),
        "original stage wait context must survive cleanup failure: {diagnostic}"
    );
    assert!(
        diagnostic.contains("Failed to reap"),
        "cleanup's real reaping failure must remain visible: {diagnostic}"
    );
}

#[tokio::test]
async fn terminal_input_pipe_fixture() {
    let Some(root) = std::env::var_os("OMG_OMARCHY_PIPE_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let lock = open_owned_file(&root.join("lock")).expect("private pipe lock");
    lock.try_lock().expect("private pipe lease");
    let log = open_owned_file(&root.join("log")).expect("private pipe transcript");
    let shell = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    if std::env::var_os("OMG_OMARCHY_MISSING_STDIN_FIXTURE").is_some() {
        let _signals = Interruptions::new().expect("register signals before closing stdin");
        nix::unistd::close(nix::libc::STDIN_FILENO).expect("close input only in isolated fixture");
        tokio::time::timeout(
            Duration::from_secs(3),
            execute_logged(
                &shell,
                &[
                    "-c",
                    "if IFS= read -r answer; then exit 19; fi; printf 'EOF received\\n'",
                ],
                &lock,
                &log,
                &transport_runtime(),
            ),
        )
        .await
        .expect("closed stdin must forward EOF instead of stranding the coordinator")
        .expect("coordinator accepts absent input as EOF");
        let transcript =
            std::fs::read_to_string(root.join("log")).expect("absent-input transcript");
        assert!(transcript.contains("EOF received"));
        assert!(transcript.contains("OMG Omarchy update finished: exit status: 0"));
        return;
    }
    execute_logged(
            &shell,
            &["-c", "printf 'Enter value: '; IFS= read -r value; printf 'received:<%s>\\n' \"$value\"; if IFS= read -r extra; then exit 19; fi"],
            &lock,
            &log, &transport_runtime()).await.expect("pipe bytes and EOF reach the owned terminal");
    let transcript = std::fs::read_to_string(root.join("log")).expect("pipe transcript");
    assert!(
        transcript.contains("received:<literal; $(not-a-command) \\tail>"),
        "{transcript}"
    );
    assert!(
        transcript.contains("OMG Omarchy update finished: exit status: 0"),
        "{transcript}"
    );
}

#[tokio::test]
async fn terminal_input_socket_fixture() {
    if std::env::var_os("OMG_OMARCHY_SOCKET_FIXTURE").is_none() {
        return;
    }
    let error = terminal_input()
        .err()
        .expect("socket stdin cannot be reopened as terminal input");
    assert!(error.to_string().contains("Cannot open update input"));
    assert!(error.downcast_ref::<std::io::Error>().is_some());
}

#[test]
fn migration_state_defaults_to_the_session_home() -> Result<()> {
    const CHILD: &str = "OMG_OMARCHY_DEFAULT_STATE_FIXTURE";
    if std::env::var_os(CHILD).is_some() {
        let home = PathBuf::from(std::env::var_os("HOME").context("fixture home")?);
        assert_eq!(
            OmarchyRuntime::migration_state()?,
            home.join(".local/state/omarchy/migrations")
        );
        return Ok(());
    }
    let owner = private_directory();
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::migration_state_defaults_to_the_session_home",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("HOME", owner.path())
        .env_remove("OMARCHY_MIGRATION_STATE")
        .output()?;
    let diagnostic = format!("default migration state: {}", FixtureOutput(&output));
    assert!(output.status.success(), "{diagnostic}");
    Ok(())
}

#[test]
fn transport_inheritance_action_contains_failures_and_preserves_file_identity() -> Result<()> {
    use crate::core::testing::run_isolated_test;
    if run_isolated_test(
        "cli::packages::update::omarchy::tests::transport_inheritance_action_contains_failures_and_preserves_file_identity",
    ) {
        return Ok(());
    }
    let owner = private_directory();
    let lock = open_owned_file(&owner.path().join("lock"))?;
    let log = open_owned_file(&owner.path().join("log"))?;
    let lock_identity = lock.metadata()?.ino();
    let log_identity = log.metadata()?.ino();
    let mut expose = transport_inheritance_action(lock.as_raw_fd(), log.as_raw_fd());
    expose()?;
    for file in [&lock, &log] {
        assert!(
            !FdFlag::from_bits_truncate(fcntl(file, FcntlArg::F_GETFD)?)
                .contains(FdFlag::FD_CLOEXEC)
        );
        set_descriptor_inheritance(file.as_raw_fd(), false)?;
    }
    assert_eq!(lock.metadata()?.ino(), lock_identity);
    assert_eq!(log.metadata()?.ino(), log_identity);
    for operation in [
        DescriptorOperation::ReadFlags,
        DescriptorOperation::WriteFlags(nix::libc::FD_CLOEXEC),
    ] {
        assert_eq!(
            descriptor_control(-1, operation)
                .expect_err("invalid descriptor cannot be inspected or changed")
                .raw_os_error(),
            Some(nix::libc::EBADF)
        );
    }
    for (lock_fd, log_fd) in [(-1, log.as_raw_fd()), (lock.as_raw_fd(), -1)] {
        let result = transport_inheritance_action(lock_fd, log_fd)();
        set_descriptor_inheritance(lock.as_raw_fd(), false)?;
        set_descriptor_inheritance(log.as_raw_fd(), false)?;
        assert_eq!(
            result
                .expect_err("invalid transport descriptor refuses exec")
                .raw_os_error(),
            Some(nix::libc::EBADF)
        );
    }
    Ok(())
}

#[tokio::test]
async fn hangup_fixture() {
    if std::env::var_os("OMG_OMARCHY_HANGUP_FIXTURE").is_none() {
        return;
    }
    let mut commands = Commands::new(false, transport_runtime());
    commands.authorization = Some(tokio::spawn(std::future::pending()));
    let mut interrupted = Box::pin(interrupt());
    fixture_ready(
        &mut interrupted,
        tokio::task::yield_now(),
        "signal preceded fixture",
    )
    .await
    .expect("fixture must reach readiness");
    nix::sys::signal::kill(nix::unistd::getpid(), nix::sys::signal::Signal::SIGHUP)
        .expect("private subprocess hangup signal");
    tokio::time::timeout(Duration::from_secs(5), interrupted)
        .await
        .expect("hangup reaches graceful cancellation")
        .expect("receive hangup");
    commands.cleanup().await.expect("hangup cleanup");
    assert!(
        commands.authorization.is_none(),
        "hangup stops authorization refresh"
    );
}

#[tokio::test]
async fn terminal_disconnect_fixture() {
    let Some(root) = std::env::var_os("OMG_OMARCHY_DISCONNECT_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut commands = Commands::new(false, transport_runtime());
    commands.foreground = Some(
        foreground_group()
            .expect("attached fixture terminal")
            .expect("controlling PTY"),
    );
    commands.authorization = Some(tokio::spawn(std::future::pending()));
    let mut interrupted = Box::pin(interrupt());
    fixture_ready(
        &mut interrupted,
        tokio::task::yield_now(),
        "signal preceded disconnect fixture",
    )
    .await
    .expect("fixture must reach readiness");
    std::fs::write(
        root.join("ready"),
        nix::unistd::getpid().as_raw().to_string(),
    )
    .expect("private disconnect readiness");
    tokio::time::timeout(Duration::from_secs(5), interrupted)
        .await
        .expect("closed PTY delivers hangup")
        .expect("receive terminal hangup");
    use std::io::IsTerminal;
    assert!(
        !std::io::stdin().is_terminal(),
        "fixture must lose the actual terminal"
    );
    commands
        .cleanup()
        .await
        .expect("cleanup after controlling terminal disconnect");
    assert!(
        commands.authorization.is_none(),
        "disconnect stops authorization refresh"
    );
    std::fs::write(root.join("complete"), b"cleaned").expect("private disconnect cleanup receipt");
}

#[tokio::test]
async fn transcript_error_cleanup_fixture() {
    use std::io::Write;
    let Some(root) = std::env::var_os("OMG_OMARCHY_TRANSCRIPT_ERROR_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut interrupted = Box::pin(interrupt());
    fixture_ready(
        &mut interrupted,
        tokio::task::yield_now(),
        "signal preceded output readiness",
    )
    .await
    .expect("fixture must reach readiness");
    std::fs::write(root.join("ready"), b"ready").expect("private signal readiness");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !root.join("sealed").is_file() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("private transcript sealed");
    println!("trigger the transcript failure");
    interrupted
        .await
        .expect("inner receives transcript cancellation");
    std::io::stdout()
        .write_all(&vec![b'x'; 1024 * 1024])
        .expect("cleanup output drains before coordinator reaping");
    std::fs::write(root.join("complete"), b"cleaned").expect("output cleanup completed");
}

#[tokio::test]
async fn transport_inner_cleanup_fixture() {
    let Some(root) = std::env::var_os("OMG_OMARCHY_INNER_CLEANUP_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut interrupted = Box::pin(interrupt());
    fixture_ready(
        &mut interrupted,
        tokio::task::yield_now(),
        "signal preceded inner readiness",
    )
    .await
    .expect("fixture must reach readiness");
    std::fs::write(
        root.join("ready"),
        nix::unistd::getpid().as_raw().to_string(),
    )
    .expect("inner signal handler ready");
    interrupted.await.expect("inner receives cancellation");
    tokio::time::sleep(Duration::from_secs(4)).await;
    std::fs::write(root.join("complete"), b"cleaned").expect("slow cleanup completed");
}

#[tokio::test]
async fn transport_outer_cleanup_fixture() {
    let Some(root) = std::env::var_os("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE") else {
        return;
    };
    let root = PathBuf::from(root);
    let lock = open_owned_file(&root.join("lock")).expect("private transport lock");
    lock.try_lock().expect("private transport lease");
    let log = open_owned_file(&root.join("log")).expect("private transport transcript");
    let trigger = tokio::spawn({
        let root = root.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !root.join("ready").is_file() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("inner became ready");
            if std::env::var_os("OMG_OMARCHY_OUTER_DISCONNECT_FIXTURE").is_none() {
                nix::sys::signal::kill(nix::unistd::getpid(), nix::sys::signal::Signal::SIGTERM)
                    .expect("interrupt isolated outer coordinator");
            }
        }
    });
    let executable = std::env::current_exe().expect("test executable");
    let env = crate::core::privilege::root_controlled_program_path("env").expect("system env");
    let assignment = format!("OMG_OMARCHY_INNER_CLEANUP_FIXTURE={}", root.display());
    let result = execute_logged(
        &env,
        &[
            &assignment,
            executable.to_str().expect("test executable path"),
            "--exact",
            "cli::packages::update::omarchy::tests::transport_inner_cleanup_fixture",
            "--nocapture",
        ],
        &lock,
        &log,
        &transport_runtime(),
    )
    .await;
    trigger.await.expect("isolated signal trigger");
    assert!(
        result.is_err(),
        "cancellation must retain a failed update result"
    );
    assert_eq!(
        std::fs::read(root.join("complete")).expect("outer must await complete inner cleanup"),
        b"cleaned"
    );
}

#[tokio::test]
async fn foreground_fixture() {
    if std::env::var_os("OMG_OMARCHY_FOREGROUND_FIXTURE").is_none() {
        return;
    }
    let initial = foreground_group()
        .expect("fixture terminal")
        .expect("PTY foreground");
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let mut commands = Commands::new(false, transport_runtime());
    let status = commands
        .run_program(
            &program,
            &[
                "-c",
                "test -t 0 && test \"$(ps -o pgid= -p $$)\" = \"$(ps -o tpgid= -p $$)\"",
            ],
        )
        .await
        .expect("foreground fixture child");
    assert!(status.success(), "interactive stage must own the terminal");
    assert_eq!(
        foreground_group().expect("restored foreground"),
        Some(initial)
    );
    let mut operation = Box::pin(commands.run_program(&program, &["-c", "exec sleep 30"]));
    fixture_ready(
        &mut operation,
        tokio::time::sleep(Duration::from_millis(100)),
        "foreground child finished unexpectedly",
    )
    .await
    .expect("fixture must reach readiness");
    drop(operation);
    assert_ne!(
        foreground_group().expect("active foreground"),
        Some(initial)
    );
    commands
        .cleanup()
        .await
        .expect("foreground cancellation cleanup");
    assert_eq!(
        foreground_group().expect("cancelled foreground"),
        Some(initial)
    );
    assert!(commands.active.is_none());
}

#[test]
fn inherited_transport_startup_fixture() {
    let Some(mode) = std::env::var_os("OMG_OMARCHY_CONTAIN_FIXTURE") else {
        return;
    };
    let mode = mode.to_str().expect("fixture mode");
    let command = if mode == "other" { "status" } else { "update" };
    let args = match mode {
        "alias" => vec!["omg", "u"],
        "global-prefix" => vec!["omg", "--verbose", "--json", "update"],
        "clustered-prefix" => vec!["omg", "-vvq", "u"],
        _ => vec!["omg", command],
    }
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    if matches!(mode, "alias" | "global-prefix" | "clustered-prefix") {
        use clap::Parser;
        assert!(matches!(
            crate::cli::Cli::try_parse_from(&args)
                .expect("supported update invocation")
                .command,
            crate::cli::Commands::Update { .. }
        ));
    }
    let result = contain_inherited_transport(&args);
    if matches!(
        mode,
        "valid" | "alias" | "global-prefix" | "clustered-prefix" | "absent" | "other"
    ) {
        result.expect("valid transport or unrelated command is admitted");
    } else {
        result.expect_err("malformed transport is refused before initialization");
        return;
    }
    if !matches!(
        mode,
        "valid" | "alias" | "global-prefix" | "clustered-prefix"
    ) {
        return;
    }
    contain_inherited_transport(&args).expect("containment is idempotent");
    let lock = std::env::var(LOCK_FD).expect("fixture lock descriptor");
    let log = std::env::var(LOG_FD).expect("fixture log descriptor");
    for raw in [&lock, &log] {
        let raw = transport_descriptor(raw).expect("fixture descriptor");
        // SAFETY: F_GETFD observes the inherited integer without adopting ownership.
        #[expect(unsafe_code, reason = "observe isolated startup descriptor flags")]
        let flags = unsafe { nix::libc::fcntl(raw, nix::libc::F_GETFD) };
        assert!(
            flags >= 0 && flags & nix::libc::FD_CLOEXEC != 0,
            "transport is contained before any helper exec"
        );
    }
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    let status = std::process::Command::new(program)
        .args([
            "-c",
            "test ! /proc/self/fd/$1 -ef \"$2\" && test ! /proc/self/fd/$3 -ef \"$4\"",
            "fixture",
            &lock,
            &std::env::var("OMG_OMARCHY_CONTAIN_LOCK_PATH").expect("fixture lock path"),
            &log,
            &std::env::var("OMG_OMARCHY_CONTAIN_LOG_PATH").expect("fixture log path"),
        ])
        .status()
        .expect("unrelated real helper runs");
    assert!(
        status.success(),
        "unrelated exec cannot retain either transport inode"
    );
}

#[tokio::test]
async fn runtime_environment_fixture() -> Result<()> {
    let Some(mode) = std::env::var_os("OMG_OMARCHY_RUNTIME_ENV_FIXTURE") else {
        return Ok(());
    };
    let directory = std::env::current_dir()?;
    let observed = directory.join("observed-environment");
    let shell = crate::core::privilege::root_controlled_program_path("sh")?;
    let runtime = OmarchyRuntime {
        root: PathBuf::from("/usr/share/omarchy"),
        migration_state: OmarchyRuntime::migration_state()?,
    };
    let args = [
        "-c",
        "printf '%s\\n%s\\n' \"$OMARCHY_PATH\" \"$OMARCHY_MIGRATION_STATE\" > \"$1\"",
        "runtime-fixture",
        observed
            .to_str()
            .context("private runtime observation path is UTF8")?,
    ];
    if mode == "stage" {
        let mut commands = Commands::new(false, runtime.clone());
        let status =
            tokio::time::timeout(Duration::from_secs(10), commands.run_program(&shell, &args))
                .await
                .context("inert stage environment observation timed out")??;
        anyhow::ensure!(status.success(), "inert stage observation failed");
    } else {
        anyhow::ensure!(mode == "coordinator", "unknown runtime environment fixture");
        let lock = open_owned_file(&directory.join("lock"))?;
        lock.try_lock()?;
        let log = open_owned_file(&directory.join("log"))?;
        tokio::time::timeout(
            Duration::from_secs(10),
            execute_logged(&shell, &args, &lock, &log, &runtime),
        )
        .await
        .context("inert coordinator environment observation timed out")??;
    }
    assert_eq!(
        std::fs::read_to_string(observed)?,
        format!(
            "/usr/share/omarchy\n{}\n",
            directory.join("markers").display()
        ),
        "selected installed runtime and resolved migration state must reach the actual child instead of caller checkout/relative environment"
    );
    Ok(())
}

#[tokio::test]
async fn selected_migration_runtime_fixture() -> Result<()> {
    let Some(selected) = std::env::var_os("OMG_OMARCHY_SELECTED_RUNTIME_FIXTURE") else {
        return Ok(());
    };
    if let Ok(variable) = std::env::var("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE") {
        let error = OmarchyRuntime::discover()
            .expect_err("explicit empty runtime variables refuse before helper discovery");
        assert!(
            error.to_string().contains(&variable) && error.to_string().contains("non-empty"),
            "{error:#}"
        );
        return Ok(());
    }
    let selected = PathBuf::from(selected);
    let runtime = OmarchyRuntime {
        root: selected.clone(),
        migration_state: OmarchyRuntime::migration_state()?,
    };
    assert_eq!(
        runtime.migration_state,
        std::env::current_dir()?.join("markers")
    );
    let mut commands = Commands::new(false, runtime);
    if std::env::var_os("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE").is_some() {
        let error = commands
            .runtime
            .check_pending_migrations()
            .expect_err("selected runtime external AUR migration must refuse");
        assert!(
            error.to_string().contains("external package helper"),
            "{error:#}"
        );
        std::fs::write(
            commands.runtime.migration_state.join("0001.sh"),
            b"complete",
        )
        .expect("completed selected-runtime migration fixture");
        commands.runtime.check_pending_migrations()?;
    } else {
        commands.runtime.check_pending_migrations()?;
    }
    let shell = crate::core::privilege::root_controlled_program_path("sh")?;
    let output = std::env::current_dir()?.join("selected-runtime-observed");
    let status = commands
        .run_program(
            &shell,
            &[
                "-c",
                "printf '%s' \"$OMARCHY_PATH\" > \"$1\"",
                "runtime-fixture",
                output.to_str().context("private output UTF8")?,
            ],
        )
        .await?;
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(output)?,
        selected.to_str().context("selected root UTF8")?
    );
    Ok(())
}

#[tokio::test]
async fn native_facetimehd_migration_covers_unmatched_and_full_install_flow() {
    if crate::core::testing::run_isolated_test(
        "cli::packages::update::omarchy::tests::native_facetimehd_migration_covers_unmatched_and_full_install_flow",
    ) {
        return;
    }
    native_migrations::check_facetimehd_installation().await;
}

#[tokio::test]
async fn native_pi_coding_agent_and_kmscon_migrations_cover_mise_cleanup_and_install() {
    if crate::core::testing::run_isolated_test(
        "cli::packages::update::omarchy::tests::native_pi_coding_agent_and_kmscon_migrations_cover_mise_cleanup_and_install",
    ) {
        return;
    }
    native_migrations::check_pi_and_kmscon_installation().await;
}
