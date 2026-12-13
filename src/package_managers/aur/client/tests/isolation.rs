use super::*;

#[test]
fn chroot_launchers_detach_before_starting_devtools() -> Result<()> {
    for (helper, arguments) in [
        (
            "pkgctl",
            vec!["-w", "--", "/usr/bin/pkgctl", "build", "--clean"],
        ),
        (
            "makechrootpkg",
            vec![
                "-w",
                "--",
                "/usr/bin/makechrootpkg",
                "-r",
                "/var/lib/archbuild",
                "--",
            ],
        ),
    ] {
        let command = chroot_build_command(true, |name| {
            anyhow::ensure!(
                name == "setsid" || name == helper,
                "unavailable fixture tool"
            );
            Ok(Path::new("/usr/bin").join(name))
        })?;
        let command = command.as_std();
        assert_eq!(command.get_program(), "/usr/bin/setsid");
        assert!(
            command
                .get_args()
                .eq(arguments.into_iter().map(std::ffi::OsStr::new))
        );
    }
    let unavailable = chroot_build_command(true, |name| {
        assert_eq!(name, "setsid");
        anyhow::bail!("session launcher unavailable")
    });
    assert!(unavailable.is_err());
    let unavailable = chroot_build_command(false, |name| {
        anyhow::ensure!(name == "setsid", "devtools unavailable in fixture");
        Ok(PathBuf::from("/usr/bin/setsid"))
    })
    .expect_err("chroot builds require a devtools launcher");
    assert!(
        unavailable
            .to_string()
            .contains("Chroot build requires devtools")
    );
    Ok(())
}

#[tokio::test]
async fn reviewed_chroot_launch_waits_for_the_detached_helper() -> Result<()> {
    let state = tempfile::tempdir()?;
    let mut client = AurClient::new()?;
    client.build_dir = state.path().join("build");
    client.settings.aur.allow_network = true;
    client.settings.aur.allow_unsafe_builds = true;
    let env = client.makepkg_env(state.path()).await?;
    let status = client
        .run_chroot_build_with(state.path(), &env, "demo", |program| {
            if program == "pkgctl" {
                return crate::core::privilege::root_controlled_program_path("true");
            }
            assert_eq!(program, "setsid");
            crate::core::privilege::root_controlled_program_path(program)
        })
        .await?;
    assert!(status.success());
    Ok(())
}

#[tokio::test]
async fn package_base_file_locks_reject_symlinks_and_hardlinks() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let directory = private_fixture_dir()?;
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let locks = client.build_dir.join("_locks");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&locks)?;
    let ordinary = client.acquire_package_base_file_lock("ordinary").await?;
    drop(ordinary);
    let target = directory.path().join("unrelated");
    std::fs::write(&target, b"unrelated inode")?;
    let lock_path = locks.join("shared-base.lock");
    std::os::unix::fs::symlink(&target, &lock_path)?;
    assert!(
        client
            .acquire_package_base_file_lock("shared-base")
            .await
            .is_err(),
        "a package-base lock must not follow a symlink to an unrelated inode"
    );
    std::fs::remove_file(&lock_path)?;
    std::fs::hard_link(&target, &lock_path)?;
    assert!(
        client
            .acquire_package_base_file_lock("shared-base")
            .await
            .is_err(),
        "a package-base lock must not share an unrelated hardlinked inode"
    );
    assert_eq!(std::fs::read(target)?, b"unrelated inode");
    Ok(())
}

#[test]
fn sandbox_build_root_keeps_existing_mounts_visible_and_identity_stable() -> Result<()> {
    let first = [
        Path::new("/omg-build/checkout"),
        Path::new("/cache/first/packages"),
    ];
    let second = [
        Path::new("/omg-build/checkout"),
        Path::new("/cache/second/packages"),
    ];
    let root = sandbox_build_root(&first)?;
    for destination in first {
        let diagnostic = format!(
            "build root {} must not obscure mount {}",
            root.display(),
            destination.display()
        );
        assert!(
            !destination.starts_with(&root) && !root.starts_with(destination),
            "{diagnostic}"
        );
    }
    assert_eq!(root, sandbox_build_root(&second)?);
    assert_eq!(
        sandbox_build_root(&[Path::new("/omg-builder/cache")])?,
        Path::new(SANDBOX_BUILD_ROOT)
    );
    assert!(sandbox_build_root(&[Path::new("/")]).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn spawn_logged_sandbox_fixture(
    client: AurClient,
    mut command: Command,
    package: &'static str,
) -> tokio::task::JoinHandle<Result<std::process::ExitStatus>> {
    tokio::spawn(async move {
        client
            .run_logged_build_command(&mut command, package, BuildIsolation::ProcessGroup)
            .await
    })
}

#[cfg(target_os = "linux")]
pub(super) async fn logged_sandbox_fixture_readiness(
    listener: &tokio::net::TcpListener,
    runner: &mut tokio::task::JoinHandle<Result<std::process::ExitStatus>>,
    log_path: &Path,
) -> tokio::net::TcpStream {
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(5), listener.accept()) => {
            result.expect("build child must signal readiness").expect("accept readiness").0
        }
        result = runner => {
            let log = std::fs::read_to_string(log_path).unwrap_or_default();
            panic!("sandbox exited before child readiness: {result:?}\nlog:\n{log}");
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn descendant_command(directory: &tempfile::TempDir, port: &str) -> Command {
    let mut command = sandbox_command(directory.path(), "builder").unwrap();
    // Keep the host /proc mount so the child can report its host PID after
    // PID isolation. Production mounts a fresh /proc instead. Do not bind
    // the whole host root: a read-only /dev makes `cmd &` fail opening
    // /dev/null, and Docker cgroup mounts break --ro-bind / /. A socket
    // provides readiness and bounds the child's lifetime if setup fails.
    command.args([
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/lib64",
        "/lib64",
        "--symlink",
        "/usr/bin",
        "/bin",
        "--ro-bind",
        "/proc",
        "/proc",
        "--dev",
        "/dev",
        "--",
        "/bin/bash",
        "-c",
    ]);
    command.arg(
        r#"/bin/bash -c '
                exec 3<>/dev/tcp/127.0.0.1/"$1" || exit 1
                read -r host_pid rest < /proc/self/stat
                printf "%s\n" "$host_pid" >&3
                read -r -t 30 finish <&3
            ' child "$1" & wait"#,
    );
    command.arg("build").arg(port).stdin(Stdio::null());
    command
}

pub(super) fn fakeroot_command(temp: &tempfile::TempDir, uid: u32, gid: u32) -> Command {
    let mut command = Command::new("bwrap");
    command
        .arg("--unshare-user")
        .arg("--uid")
        .arg(uid.to_string())
        .arg("--gid")
        .arg(gid.to_string())
        .args(["--cap-drop", "ALL"]);
    command.args([
        "--clearenv",
        "--ro-bind",
        "/",
        "/",
        "--tmpfs",
        "/tmp",
        "--bind",
    ]);
    command.arg(temp.path()).arg(temp.path());
    command.args(["--chdir"]);
    command.arg(temp.path());
    command.args([
        "--setenv",
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/bin",
        "--setenv",
        SANDBOX_FAKEROOT_ENV.0,
        SANDBOX_FAKEROOT_ENV.1,
        "--",
        "sh",
        "-eu",
        "-c",
        concat!(
            "test \"$(id -u)\" != 0; ",
            "test \"$(id -g)\" != 0; ",
            "grep -Eq \"^CapEff:[[:space:]]+0+$\" /proc/self/status; ",
            "grep -Eq \"^CapPrm:[[:space:]]+0+$\" /proc/self/status; ",
            "cat /proc/self/uid_map; ",
            "awk -v uid=\"$(id -u)\" ",
            "'NR == 1 { if ($1 != uid || $3 != 1) exit 1 } ",
            "END { if (NR != 1) exit 1 }' /proc/self/uid_map; ",
            "test \"$(cat source/nested/file)\" = payload; ",
            "printf control > destination/control; ",
            "owner=$(stat -c '%u:%g' source/nested/file); ",
            "if chown 0:0 source/nested/file; then ",
            "echo 'real chown unexpectedly succeeded' >&2; exit 1; fi; ",
            "test \"$(stat -c '%u:%g' source/nested/file)\" = \"$owner\"; ",
            "fakeroot sh -eu -c '",
            "chown -R 0:0 source; ",
            "test \"$(stat -c '%u:%g' source/nested/file)\" = 0:0; ",
            "cp -a source/. destination/copied; ",
            "test \"$(stat -c '%u:%g' destination/copied/nested/file)\" = 0:0'",
        ),
    ]);
    command
}
