use super::*;

// These probes use the production native launcher and logged runner. Only
// makepkg is replaced, with a disposable shell that starts a real child.
pub(super) async fn native_build_cleanup_probe(mode: &'static str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Subreaper state is process-wide. Run one probe in a fresh test process
    // so adoption cannot steal children from concurrently running tests.
    const PROBE_MODE: &str = "OMG_NATIVE_BUILD_PROBE_MODE";
    if std::env::var(PROBE_MODE).as_deref() != Ok(mode) {
        let test_name = match mode {
            "timeout" => "native_build_timeout_terminates_descendants",
            "capture" => "native_build_capture_failure_terminates_descendants",
            "cancel" => "native_build_cancellation_terminates_descendants",
            "cancel-delayed" => "native_build_delayed_startup_cancellation_terminates_descendants",
            "startup-failure" => "native_build_startup_failure_reports_exit_status",
            "status" => "native_build_preserves_exit_status",
            _ => anyhow::bail!("unknown native probe mode: {mode}"),
        };
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("package_managers::aur::client::tests::{test_name}"),
                "--nocapture",
            ])
            .env(PROBE_MODE, mode)
            .kill_on_drop(true)
            .status()
            .await?;
        anyhow::ensure!(
            status.success(),
            "isolated native {mode} probe failed: {status}"
        );
        return Ok(());
    }
    // The exact probe child must observe the context being tested. A
    // namespace wrapper's identity alone does not establish this child's
    // inherited process group after the isolation subprocess is launched.
    const EXPECT_PARENT_GROUP: &str = "OMG_NATIVE_BUILD_EXPECT_PARENT_PGRP";
    let probe_pid = std::process::id();
    let probe_uid = nix::unistd::getuid().as_raw();
    let probe_group = nix::unistd::getpgrp().as_raw();
    println!(
        "[native-build-probe-context] mode={mode} pid={probe_pid} uid={probe_uid} pgrp={probe_group}"
    );
    if let Some(expected) = std::env::var_os(EXPECT_PARENT_GROUP) {
        match expected.to_str() {
            Some("zero") => anyhow::ensure!(
                probe_group == 0,
                "native {mode} probe expected inherited group zero; actual PID {probe_pid}, PGID {probe_group}"
            ),
            Some("nonzero") => anyhow::ensure!(
                probe_group > 0,
                "native {mode} probe expected a visible inherited group; actual PID {probe_pid}, PGID {probe_group}"
            ),
            _ => anyhow::bail!("{EXPECT_PARENT_GROUP} must be 'zero' or 'nonzero' when configured"),
        }
    }
    nix::sys::prctl::set_child_subreaper(true)?;
    let directory = tempfile::tempdir()?;
    let fixture = directory.path().join("makepkg");
    std::fs::write(
        &fixture,
        "#!/bin/sh\ncase \"$1\" in status|startup-failure) exit 23;; cancel-delayed) sleep 3;; esac\nsleep 30 &\nchild=$!\ncat /proc/$$/stat > session\ncat /proc/$$/status > status\ncat /proc/$child/stat > descendant\nprintf '%s %s\\n' $$ $child > identities.tmp\nmv identities.tmp identities\nif [ \"$1\" = capture ]; then head -c 4096 /dev/zero; fi\nwait\n",
    )?;
    std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o700))?;
    let path = directory.path().to_path_buf();
    let task_path = path.clone();
    let mut worker = tokio::spawn(async move {
        let client = AurClient {
            build_dir: task_path.clone(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
        };
        let mut command = native_build_command()?;
        command
            .env("PATH", format!("{}:/usr/bin", task_path.display()))
            .current_dir(&task_path)
            .arg(mode);
        client
            .run_logged_build_command_with_limits(
                &mut command,
                "native-probe",
                64,
                if mode == "timeout" {
                    Duration::from_millis(300)
                } else if mode.starts_with("cancel") {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(3)
                },
                BuildIsolation::NativeSession,
            )
            .await
    });
    if mode == "status" {
        assert_eq!(worker.await??.code(), Some(23));
        return Ok(());
    }
    // Cancellation starts after the fixture publishes its complete identity,
    // not after an assumed two-second launcher startup. Its build deadline
    // stays separate from the unchanged two-second kill/reap deadline below.
    let startup_budget = if mode.starts_with("cancel") {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(2)
    };
    let ready = tokio::time::timeout(startup_budget, async {
        while !path.join("identities").exists() {
            if mode.starts_with("cancel") || mode == "startup-failure" {
                tokio::select! {
                    result = &mut worker => {
                        let status = result.context("native probe worker failed before readiness")?
                            .context("native build failed before fixture readiness")?;
                        anyhow::bail!("native build exited before fixture readiness: {status}");
                    }
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            } else {
                // Capture/timeout intentionally finish before this loop
                // observes readiness. Preserve their result for the oracle.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("native build fixture did not become ready")
    .and_then(std::convert::identity);
    if ready.is_err() && !worker.is_finished() {
        worker.abort();
        assert!(
            (&mut worker)
                .await
                .expect_err("startup worker aborted")
                .is_cancelled()
        );
    }
    if mode == "startup-failure" {
        let error = ready.expect_err("early fixture exit must fail readiness");
        assert!(format!("{error:#}").contains("exit status: 23"));
        return Ok(());
    }
    ready?;
    let identities = std::fs::read_to_string(path.join("identities"))?;
    let pids = identities
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(pids.len(), 2);
    let leader_stat = std::fs::read_to_string(path.join("session"))?;
    let descendant_stat = std::fs::read_to_string(path.join("descendant"))?;
    let descendant_fields: Vec<_> = descendant_stat.split_whitespace().collect();
    assert_ne!(
        descendant_fields[2], "Z",
        "fixture descendant started alive"
    );
    assert_eq!(descendant_fields[3], pids[0].to_string());
    assert_eq!(descendant_fields[4], pids[0].to_string());
    if mode.starts_with("cancel") {
        worker.abort();
        assert!(worker.await.expect_err("worker aborted").is_cancelled());
    } else {
        let error = worker.await?.expect_err("bounded native build must fail");
        assert!(format!("{error:#}").contains(if mode == "timeout" {
            "duration limit"
        } else {
            "log exceeded its byte limit"
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let running: Vec<_> = pids
        .iter()
        .copied()
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| stat.split_whitespace().nth(2) != Some("Z"))
        })
        .collect();
    // Clean up the known disposable session even when the regression fails.
    terminate_build_group(pids[0])?;
    // The runner owns makepkg. Its shell can reap sleep before dying;
    // otherwise this isolated subreaper adopts and reaps that exact PID.
    // ECHILD alone is insufficient: the PID must also be absent from proc.
    let descendant = nix::unistd::Pid::from_raw(i32::try_from(pids[1])?);
    checked_reap_native_probe_child(descendant, Duration::from_secs(2)).await?;
    assert!(
        running.is_empty(),
        "native {mode} left running PIDs {running:?}; initial identity {leader_stat:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while pids
            .iter()
            .any(|pid| Path::new(&format!("/proc/{pid}")).exists())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("native build processes must be reaped, including adopted descendants")?;
    let fields: Vec<_> = leader_stat.split_whitespace().collect();
    assert_eq!(
        fields[3],
        std::process::id().to_string(),
        "no forked launcher intermediary"
    );
    assert_eq!(
        fields[4],
        pids[0].to_string(),
        "build owns its process group"
    );
    assert_eq!(fields[5], pids[0].to_string(), "build owns its session");
    assert_eq!(fields[6], "0", "build has no controlling TTY");
    assert!(std::fs::read_to_string(path.join("status"))?.contains("NoNewPrivs:\t1"));
    Ok(())
}

pub(super) async fn checked_reap_native_probe_child(
    pid: nix::unistd::Pid,
    budget: Duration,
) -> Result<Option<nix::sys::wait::WaitStatus>> {
    let reaped = reap_native_probe_child(pid, budget).await?;
    if let Some(status) = reaped {
        assert_eq!(
            status,
            nix::sys::wait::WaitStatus::Signaled(pid, nix::sys::signal::Signal::SIGKILL, false),
            "adopted descendant must have been terminated"
        );
    }
    Ok(reaped)
}

pub(super) async fn reap_native_probe_child(
    pid: nix::unistd::Pid,
    budget: Duration,
) -> Result<Option<nix::sys::wait::WaitStatus>> {
    tokio::time::timeout(budget, async {
        loop {
            match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                Err(nix::errno::Errno::ECHILD) => {
                    match std::fs::symlink_metadata(format!("/proc/{pid}")) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(None);
                        }
                        Err(error) => return Err(anyhow::Error::from(error)),
                        Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
                Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => return result.map(Some).map_err(anyhow::Error::from),
            }
        }
    })
    .await
    .context("native fixture descendant remains present or unreaped")?
}
