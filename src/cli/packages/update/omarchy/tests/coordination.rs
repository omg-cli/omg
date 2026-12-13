use std::fs::File;
use std::os::fd::AsRawFd;
use std::process::Stdio;
use std::time::Duration;

use anyhow::Result;
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use tokio::process::Command;

use super::super::pty::execute_logged;
use super::super::{
    InheritedTransport, LOCK_FD, LOG_FD, duplicate_inherited, inherited_lock, inherited_transport,
    open_owned_file, probe_existing_lock, transport_descriptor, transport_inheritance_action,
    validate_file,
};
use super::fixtures::{fixture_success, private_directory, transport_runtime};

#[derive(Debug, Default)]
pub(super) struct DescriptorObservation {
    pub(super) samples: u64,
    pub(super) inherited: [u64; 2],
    pub(super) inspection_error: Option<(usize, nix::errno::Errno)>,
    pub(super) expired: bool,
}

pub(super) fn observe_coordination_descriptors(
    files: &[std::sync::Arc<File>; 2],
    ready: &std::sync::Barrier,
    done: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
) -> DescriptorObservation {
    let mut observed = DescriptorObservation::default();
    loop {
        for (index, file) in files.iter().enumerate() {
            match fcntl(file.as_ref(), FcntlArg::F_GETFD) {
                Ok(flags) => {
                    if !FdFlag::from_bits_truncate(flags).contains(FdFlag::FD_CLOEXEC) {
                        observed.inherited[index] += 1;
                    }
                }
                Err(error) => {
                    observed.inspection_error.get_or_insert((index, error));
                }
            }
        }
        observed.samples += 1;
        if observed.samples == 1 {
            ready.wait();
        }
        if done.load(std::sync::atomic::Ordering::Acquire) {
            return observed;
        }
        if std::time::Instant::now() >= deadline {
            observed.expired = true;
            return observed;
        }
    }
}

#[test]
fn descriptor_observer_detects_inheritable_files_and_deadline_expiry() {
    use std::sync::{Arc, Barrier, atomic::AtomicBool};
    let owner = private_directory();
    let lock = Arc::new(open_owned_file(&owner.path().join("probe-lock")).unwrap());
    let log = Arc::new(open_owned_file(&owner.path().join("probe-log")).unwrap());
    for (flags, finished, expected) in [
        (FdFlag::empty(), false, [1, 0]),
        (FdFlag::FD_CLOEXEC, true, [0, 0]),
    ] {
        fcntl(lock.as_ref(), FcntlArg::F_SETFD(flags)).unwrap();
        let ready = Arc::new(Barrier::new(2));
        let observer = std::thread::spawn({
            let files = [Arc::clone(&lock), Arc::clone(&log)];
            let ready = Arc::clone(&ready);
            move || {
                observe_coordination_descriptors(
                    &files,
                    &ready,
                    &AtomicBool::new(finished),
                    std::time::Instant::now(),
                )
            }
        });
        ready.wait();
        let observed = observer.join().unwrap();
        assert_eq!(observed.samples, 1);
        assert_eq!(observed.inherited, expected);
        assert_eq!(observed.inspection_error, None);
        assert_eq!(observed.expired, !finished);
    }
}

#[test]
fn coordination_refuses_aliases_writable_files_and_replaced_names() {
    use std::os::unix::fs::PermissionsExt;
    let owner = private_directory();
    let path = owner.path().join("update.lock");
    let original = open_owned_file(&path).expect("owned lock");
    original.try_lock().expect("first updater");
    assert!(
        open_owned_file(&path)
            .expect("same lock inode")
            .try_lock()
            .is_err()
    );
    let displaced = owner.path().join("displaced");
    std::fs::rename(&path, &displaced).expect("private replacement fault");
    std::fs::write(&path, b"replacement").expect("replacement inode");
    assert!(validate_file(&original, &path).is_err());
    std::fs::remove_file(&path).expect("remove replacement");
    std::os::unix::fs::symlink(&displaced, &path).expect("private alias");
    assert!(open_owned_file(&path).is_err());
    std::fs::remove_file(&path).expect("remove symlink");
    std::fs::hard_link(&displaced, &path).expect("private hardlink");
    assert!(open_owned_file(&path).is_err());
    std::fs::remove_file(&path).expect("remove hardlink");
    std::fs::rename(&displaced, &path).expect("restore original name");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
        .expect("private mode fault");
    assert!(open_owned_file(&path).is_err());
    assert!(open_owned_file(&owner.path().join("missing/file")).is_err());
}

#[test]
fn inherited_transport_has_one_validated_pair_or_no_handoff() -> Result<()> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    assert_eq!(inherited_transport(None, None)?, None);
    assert_eq!(
        inherited_transport(Some("3".into()), Some("4".into()))?,
        Some(InheritedTransport { lock: 3, log: 4 })
    );
    for (lock, log) in [
        (Some("3"), None),
        (None, Some("4")),
        (Some("3"), Some("03")),
        (Some("garbage"), Some("4")),
        (Some("3"), Some("2147483648")),
        (Some("0"), Some("4")),
        (Some("3"), Some("-1")),
    ] {
        assert!(inherited_transport(lock.map(OsString::from), log.map(OsString::from)).is_err());
    }
    for (lock, log) in [
        (OsString::from_vec(vec![0xff]), "4".into()),
        ("3".into(), OsString::from_vec(vec![0xff])),
        (
            OsString::from_vec(vec![0xff]),
            OsString::from_vec(vec![0xff]),
        ),
    ] {
        assert!(inherited_transport(Some(lock), Some(log)).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn rejected_lock_probe_releases_its_lease_while_child_retains_descriptor() {
    use tokio::io::AsyncReadExt;
    let owner = private_directory();
    let path = owner.path().join("probe");
    let probe = open_owned_file(&path).unwrap();
    let raw = probe.as_raw_fd();
    let inert_log = open_owned_file(&owner.path().join("inert-log")).unwrap();
    let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
    let mut command = Command::new(shell);
    command
        .args(["-c", "printf ready; IFS= read -r line || :"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: the owned probe stays open until spawn completes. Only the
    // async-signal-safe integer fcntl helper runs in the child after fork.
    #[expect(
        unsafe_code,
        reason = "inherit one inert descriptor in the owned regression fixture"
    )]
    unsafe {
        command.pre_exec(transport_inheritance_action(raw, inert_log.as_raw_fd()));
    }
    let mut child = command.spawn().unwrap();
    drop(command);
    drop(inert_log);
    let mut ready = [0_u8; 5];
    tokio::time::timeout(
        Duration::from_secs(3),
        child.stdout.as_mut().unwrap().read_exact(&mut ready),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&ready, b"ready");
    assert!(!probe_existing_lock(&probe).unwrap());
    drop(probe);
    assert!(child.try_wait().unwrap().is_none());
    let independent = open_owned_file(&path).unwrap();
    let result = independent.try_lock();
    drop(child.stdin.take());
    assert!(
        tokio::time::timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    result.expect("rejected probe must release its lease before an inherited copy closes");
    independent.unlock().unwrap();
}

#[test]
fn inherited_descriptors_are_bound_to_their_owned_inodes() {
    let owner = private_directory();
    let path = owner.path().join("handoff");
    let file = open_owned_file(&path).expect("owned handoff");
    let raw = file.as_raw_fd();
    assert!(inherited_lock(raw, &path).is_err());
    file.try_lock().expect("original inherited lease");
    inherited_lock(raw, &path).expect("verified existing lock lease");
    let duplicate = duplicate_inherited(raw, &path).expect("matching inherited inode");
    duplicate
        .try_lock()
        .expect("duplicated open description owns the same lock");
    assert!(
        FdFlag::from_bits_truncate(fcntl(&duplicate, FcntlArg::F_GETFD).expect("duplicate flags"))
            .contains(FdFlag::FD_CLOEXEC)
    );
    for invalid in ["garbage", "-1", "0", "1", "2", "2147483647"] {
        assert!(
            transport_descriptor(invalid)
                .and_then(|raw| duplicate_inherited(raw, &path))
                .is_err(),
            "{invalid}"
        );
    }
    let different = owner.path().join("different");
    drop(open_owned_file(&different).expect("different inode"));
    assert!(duplicate_inherited(raw, &different).is_err());
}

#[tokio::test]
async fn parent_coordination_descriptors_stay_close_on_exec_during_launch() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};

    let owner = private_directory();
    let lock = Arc::new(open_owned_file(&owner.path().join("lock")).expect("private lease"));
    lock.try_lock().expect("exclusive fixture lease");
    let log = Arc::new(open_owned_file(&owner.path().join("log")).expect("private transcript"));
    let program = crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
    for file in [&lock, &log] {
        assert!(
            FdFlag::from_bits_truncate(
                fcntl(file.as_ref(), FcntlArg::F_GETFD).expect("initial coordination flags")
            )
            .contains(FdFlag::FD_CLOEXEC),
            "parent coordination descriptors start close-on-exec"
        );
    }

    let ready = Arc::new(Barrier::new(2));
    let done = Arc::new(AtomicBool::new(false));
    let observer = {
        let lock = Arc::clone(&lock);
        let log = Arc::clone(&log);
        let ready = Arc::clone(&ready);
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            observe_coordination_descriptors(
                &[lock, log],
                &ready,
                &done,
                std::time::Instant::now() + Duration::from_secs(20),
            )
        })
    };
    ready.wait();
    let mut launches = 0;
    let result = tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..32 {
                execute_logged(
                    &program,
                    &[
                        "-c",
                        "test -t 0 && test -t 1 && test -f \"/proc/self/fd/$OMG_OMARCHY_LOCK_FD\" && test -f \"/proc/self/fd/$OMG_OMARCHY_LOG_FD\"",
                    ],
                    &lock,
                    &log, &transport_runtime())
                .await?;
                launches += 1;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
    done.store(true, Ordering::Release);
    let observation = observer.join();

    let DescriptorObservation {
        samples,
        inherited,
        inspection_error,
        expired,
    } = observation.expect("descriptor observer joins before checking launch results");
    assert!(
        !expired,
        "descriptor observer exceeded its independent deadline"
    );
    assert_eq!(
        inspection_error, None,
        "owned descriptors remain inspectable"
    );
    assert!(
        samples > 1,
        "observer sampled both descriptors during launches"
    );
    result
        .expect("inert transport launches finish within ten seconds")
        .expect("child receives both genuine coordination descriptors");
    assert_eq!(launches, 32, "every real transport launch completes");
    assert_eq!(
        inherited,
        [0, 0],
        "parent lock/log became inheritable in {inherited:?} of {samples} observations; concurrent exec could retain the update lease or transcript"
    );
}

#[tokio::test]
async fn startup_contains_only_complete_canonical_update_transports() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let owner = private_directory();
    let lock_path = owner.path().join("startup-lock");
    let log_path = owner.path().join("startup-log");
    let lock = open_owned_file(&lock_path)
        .expect("private startup lock")
        .try_clone()
        .expect("lock above stdio");
    let log = open_owned_file(&log_path)
        .expect("private startup log")
        .try_clone()
        .expect("log above stdio");
    let lock_fd = lock.as_raw_fd();
    let log_fd = log.as_raw_fd();
    for mode in [
        "alias",
        "global-prefix",
        "clustered-prefix",
        "valid",
        "absent",
        "other",
        "missing-lock",
        "missing-log",
        "malformed",
        "negative",
        "overflow",
        "stdio",
        "overlap",
        "encoding",
        "log-encoding",
        "log-malformed",
        "both-encoding",
        "closed",
    ] {
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::inherited_transport_startup_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_CONTAIN_FIXTURE", mode)
            .env("OMG_OMARCHY_CONTAIN_LOCK_PATH", &lock_path)
            .env("OMG_OMARCHY_CONTAIN_LOG_PATH", &log_path)
            .env_remove(LOCK_FD)
            .env_remove(LOG_FD)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if mode != "absent" {
            if mode != "missing-lock" {
                let value = match mode {
                    "other" | "malformed" => OsString::from("invalid"),
                    "negative" => OsString::from("-3"),
                    "overflow" => OsString::from("2147483648"),
                    "stdio" => OsString::from("0"),
                    "encoding" | "both-encoding" => OsString::from_vec(vec![0xff]),
                    "closed" => OsString::from(i32::MAX.to_string()),
                    _ => OsString::from(lock_fd.to_string()),
                };
                command.env(LOCK_FD, value);
            }
            if mode != "missing-log" && mode != "other" {
                command.env(
                    LOG_FD,
                    match mode {
                        "overlap" => OsString::from(format!("0{lock_fd}")),
                        "log-encoding" | "both-encoding" => OsString::from_vec(vec![0xff]),
                        "log-malformed" => OsString::from("invalid"),
                        _ => OsString::from(log_fd.to_string()),
                    },
                );
            }
        }
        // SAFETY: the closure only changes flags in this isolated fork. The
        // parent retains both Files until output has spawned and reaped it.
        #[expect(
            unsafe_code,
            reason = "pass real descriptors to isolated startup fixture"
        )]
        unsafe {
            command.pre_exec(transport_inheritance_action(lock_fd, log_fd));
        }
        let output = tokio::time::timeout(Duration::from_secs(10), command.output())
            .await
            .expect("startup fixture finishes within its deadline")
            .expect("startup fixture output");
        fixture_success(&output, format_args!("{mode}: ")).expect("owned fixture must succeed");
    }
    for file in [&lock, &log] {
        assert!(
            FdFlag::from_bits_truncate(
                fcntl(file, FcntlArg::F_GETFD).expect("parent descriptor remains open")
            )
            .contains(FdFlag::FD_CLOEXEC),
            "child handoff never changes parent's descriptor flags"
        );
    }
}
