use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

use anyhow::Result;
use tokio::process::Command;

use super::super::OmarchyRuntime;

pub(super) struct FixtureOutput<'a>(pub(super) &'a std::process::Output);

impl std::fmt::Display for FixtureOutput<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}; stdout: {}; stderr: {}",
            self.0.status,
            String::from_utf8_lossy(&self.0.stdout),
            String::from_utf8_lossy(&self.0.stderr)
        )
    }
}

pub(super) fn fixture_success(
    output: &std::process::Output,
    context: std::fmt::Arguments<'_>,
) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    anyhow::bail!("{context}{}", FixtureOutput(output));
}

#[test]
fn fixture_diagnostics_preserve_status_and_non_utf8_output() {
    use std::os::unix::process::ExitStatusExt;
    for code in [0, 7] {
        let output = std::process::Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: b"out\xff".to_vec(),
            stderr: b"err\xfe".to_vec(),
        };
        let result = fixture_success(&output, format_args!("probe: "));
        if code == 0 {
            result.expect("successful fixture accepted");
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("probe: exit status: {code}; stdout: out\u{fffd}; stderr: err\u{fffd}")
            );
        }
        assert_eq!(
            FixtureOutput(&output).to_string(),
            format!("exit status: {code}; stdout: out\u{fffd}; stderr: err\u{fffd}")
        );
    }
}

pub(super) async fn fixture_ready<T: std::fmt::Debug>(
    operation: impl std::future::Future<Output = T>,
    ready: impl std::future::Future<Output = ()>,
    context: &str,
) -> Result<()> {
    tokio::select! {
        result = operation => anyhow::bail!("{context}: {result:?}"),
        () = ready => Ok(()),
    }
}

#[tokio::test]
async fn fixture_readiness_preserves_early_completion_and_success() {
    use std::os::unix::process::ExitStatusExt;
    fixture_ready(
        std::future::pending::<Result<()>>(),
        std::future::ready(()),
        "ready",
    )
    .await
    .unwrap();
    let error = fixture_ready(
        std::future::ready(Err::<(), _>(anyhow::anyhow!("inert failure"))),
        std::future::pending(),
        "early failure",
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("early failure"));
    assert!(error.to_string().contains("inert failure"));
    let status = ExitStatus::from_raw(7 << 8);
    let error = fixture_ready(
        std::future::ready(Ok::<_, anyhow::Error>(status)),
        std::future::pending(),
        "early exit",
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("early exit"));
    assert!(error.to_string().contains(&format!("{status:?}")));
}

pub(super) async fn finish_fixture_prompt(
    child: &mut tokio::process::Child,
    prompt: std::result::Result<Result<()>, tokio::time::error::Elapsed>,
    observed: &[u8],
) -> Result<()> {
    if matches!(prompt, Ok(Ok(()))) {
        return Ok(());
    }
    child.kill().await?;
    anyhow::bail!(
        "partial prompt was not visible before input: {prompt:?}; observed {:?}",
        String::from_utf8_lossy(observed)
    );
}

#[tokio::test]
async fn prompt_failure_reaps_the_owned_fixture_and_keeps_diagnostics() {
    let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
    for expired in [false, true] {
        let mut child = Command::new(&program)
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        finish_fixture_prompt(&mut child, Ok(Ok(())), b"Enter value: ")
            .await
            .unwrap();
        assert!(child.try_wait().unwrap().is_none());
        let prompt = if expired {
            tokio::time::timeout(
                Duration::from_millis(1),
                std::future::pending::<Result<()>>(),
            )
            .await
        } else {
            Ok(Err(anyhow::anyhow!(
                "fixture closed output before its prompt"
            )))
        };
        let error = finish_fixture_prompt(&mut child, prompt, b"partial\xff")
            .await
            .expect_err("failed prompt must stop its owned child");
        let diagnostic = error.to_string();
        assert!(diagnostic.contains("partial\u{fffd}"), "{diagnostic}");
        assert!(
            diagnostic.contains(if expired {
                "Elapsed"
            } else {
                "fixture closed output"
            }),
            "{diagnostic}"
        );
        assert!(child.id().is_none());
    }
}

pub(super) struct FixtureGroup(pub(super) Option<nix::unistd::Pid>);

impl Drop for FixtureGroup {
    fn drop(&mut self) {
        if let Some(group) = self.0 {
            let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
        }
    }
}

pub(super) struct PendingFixtureGroup(pub(super) Option<PathBuf>);

fn pending_fixture_group(root: &Path) -> Option<nix::unistd::Pid> {
    let pid: i32 = std::fs::read_to_string(root.join("ready"))
        .ok()?
        .parse()
        .ok()?;
    (pid > 1 && pid != nix::unistd::getpgrp().as_raw()).then(|| nix::unistd::Pid::from_raw(pid))
}

impl Drop for PendingFixtureGroup {
    fn drop(&mut self) {
        if let Some(root) = &self.0 {
            drop(FixtureGroup(pending_fixture_group(root)));
        }
    }
}

#[tokio::test]
async fn pending_group_guard_rejects_invalid_ids_and_reaps_its_owned_fixture() {
    let owner = private_directory();
    assert_eq!(pending_fixture_group(owner.path()), None);
    for value in [
        String::new(),
        "not-a-pid".to_owned(),
        "0".to_owned(),
        "-1".to_owned(),
        "1".to_owned(),
        nix::unistd::getpgrp().to_string(),
    ] {
        std::fs::write(owner.path().join("ready"), value).unwrap();
        assert_eq!(pending_fixture_group(owner.path()), None);
    }
    let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
    let mut child = Command::new(program)
        .arg("30")
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    std::fs::write(owner.path().join("ready"), pid.to_string()).unwrap();
    assert_eq!(
        pending_fixture_group(owner.path()).unwrap().as_raw(),
        i32::try_from(pid).unwrap()
    );
    let mut disarmed = PendingFixtureGroup(Some(owner.path().to_owned()));
    disarmed.0 = None;
    drop(disarmed);
    assert!(child.try_wait().unwrap().is_none());
    drop(PendingFixtureGroup(Some(owner.path().to_owned())));
    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .unwrap()
        .unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
}

pub(super) fn private_directory() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("private Omarchy fixture")
}

pub(super) fn transport_runtime() -> OmarchyRuntime {
    OmarchyRuntime {
        root: PathBuf::from("/usr/share/omarchy"),
        migration_state: std::path::absolute("markers").expect("private transport migration state"),
    }
}

#[tokio::test]
async fn fixture_group_guard_stops_only_its_owned_group_and_can_disarm() {
    let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
    let spawn = || {
        Command::new(&program)
            .arg("30")
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let mut owned = spawn();
    let mut unrelated = spawn();
    let group = nix::unistd::Pid::from_raw(i32::try_from(owned.id().unwrap()).unwrap());
    drop(FixtureGroup(Some(group)));
    let status = tokio::time::timeout(Duration::from_secs(3), owned.wait())
        .await
        .expect("owned group is stopped promptly")
        .unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
    assert!(unrelated.try_wait().unwrap().is_none());

    let mut guard = FixtureGroup(Some(nix::unistd::Pid::from_raw(
        i32::try_from(unrelated.id().unwrap()).unwrap(),
    )));
    guard.0 = None;
    drop(guard);
    assert!(unrelated.try_wait().unwrap().is_none());
    unrelated.kill().await.expect("reap private control child");
}
