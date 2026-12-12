use super::*;

#[test]
fn historical_rebuild_version_must_predate_the_installed_package() -> Result<()> {
    let installed =
        crate::package_managers::types::parse_version("2:3-1").expect("fixture package version");
    let validate =
        |version| AurClient::check_rebuilt_rollback_version("demo", version, Some(&installed));
    validate("2:2-1")?;
    for version in ["2:3-1", "2:3-2", "3:1-1"] {
        let error = validate(version).expect_err("a rollback must not reinstall or upgrade");
        assert!(error.to_string().contains("not older than installed"));
    }
    AurClient::check_rebuilt_rollback_version("demo", "2-1", None)?;
    assert!(validate("2\0").is_err());
    Ok(())
}

pub(super) async fn exercise_review(mode: &str) -> Result<()> {
    let history = matches!(
        mode,
        "history" | "history-accept-failing-build" | "history-accept-rebuilt-archive"
    );
    let directory = if history {
        anyhow::ensure!(
            std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container"),
            "historical fixture requires the isolated container"
        );
        anyhow::ensure!(
            std::env::var_os("OMG_CACHE_DIR").is_some_and(|path| Path::new(&path).is_absolute()),
            "historical fixture requires an absolute private cache"
        );
        let cache = paths::cache_dir();
        std::fs::create_dir_all(&cache).expect("create private fixture cache");
        tempfile::tempdir_in(cache)?
    } else {
        tempfile::tempdir()?
    };
    let pkgbuild = directory.path().join("PKGBUILD");
    std::fs::write(&pkgbuild, "pkgname=demo\n").expect("write fixture file");
    std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")
        .expect("write fixture file");
    crate::core::privilege::set_yes_flag(true);
    let profile = match mode {
        "standard" | "authorize" => crate::config::AurSecurityProfile::Standard,
        _ => crate::config::AurSecurityProfile::Hardened,
    };
    if history {
        let mut settings = Settings::default();
        settings.aur.security_profile = profile;
        let client = AurClient {
            build_dir: directory.path().join("build"),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
        };
        let error = client
            .downgrade_from_history("demo", "1-1")
            .await
            .expect_err("historical fixture must not install a package");
        if mode == "history" {
            assert!(
                error.to_string().contains("Build aborted by user"),
                "{error:#}"
            );
            println!("REVIEW_DECLINED");
        } else if mode == "history-accept-failing-build" {
            assert!(
                error
                    .to_string()
                    .contains("Historical build of demo 1-1 failed"),
                "{error:#}"
            );
            let log = std::fs::read_to_string(client.build_log_path("demo"))?;
            assert!(log.contains("intentional-history-fixture-failure"), "{log}");
            println!("HISTORY_BUILD_FAILED");
        } else {
            assert!(
                error.chain().any(|cause| {
                    cause.to_string().lines().next()
                        == Some("Privilege elevation not supported in development mode.")
                }),
                "rebuilt archive must reach the installation boundary: {error:#}"
            );
            let audit = std::fs::read_to_string(paths::data_dir().join("audit/audit.jsonl"))
                .expect("read the isolated rollback audit log");
            let entries = audit
                .lines()
                .map(serde_json::from_str::<crate::core::security::audit::AuditEntry>)
                .collect::<std::result::Result<Vec<_>, _>>()
                .expect("parse the rollback audit records");
            assert!(
                entries.iter().any(|entry| {
                    entry
                        .description
                        .starts_with("Package operation aur_paired_build: succeeded;")
                        && entry.resource.contains("outputs=demo")
                        && entry.resource.contains("result=exact-match")
                }),
                "the historical archive must reproduce exactly: {entries:?}"
            );
            println!("HISTORY_ARCHIVE_VERIFIED");
        }
    } else if mode == "authorize" {
        let client = AurClient {
            build_dir: directory.path().join("build"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
        };
        let authorized = client
            .authorize_package_outputs("demo", &["demo".to_owned()])
            .await?;
        authorized
            .reviewed_digest
            .verify(&client.build_dir.join("demo"))?;
        println!("REVIEW_ACCEPTED");
    } else {
        let result = AurClient::review_pkgbuild("demo", &pkgbuild, profile).await;
        if mode == "standard" {
            result?.verify(directory.path())?;
            println!("REVIEW_ACCEPTED");
        } else {
            let error = result.expect_err("declining hardened review must abort");
            assert!(
                error.to_string().contains("Build aborted by user"),
                "{error:#}"
            );
            println!("REVIEW_DECLINED");
        }
    }
    Ok(())
}

// The child owns its terminal and global --yes flag. Input is sent only
// after the prompt appears, so an unexpected skipped prompt fails.
pub(super) const REVIEW_DRIVER: &str = r#"
import errno, os, pty, select, shutil, signal, subprocess, sys, tempfile, time
mode, executable, test_name = sys.argv[1:]
os.environ['OMG_AUR_REVIEW_PTY_MODE'] = mode
fixture = tempfile.mkdtemp(prefix='omg-review-pty-')
with open(os.path.join(fixture, 'git'), 'w') as script:
    script.write('''#!/bin/sh
set -eu
sha=0123456789abcdef0123456789abcdef01234567
if [ "$1" = clone ] && [ "$#" -eq 5 ] && [ "$2" = --filter=blob:none ] && [ "$3" = -- ] && [ "$4" = https://aur.archlinux.org/demo.git ]; then
    case "$5" in */_rollback/demo-*) exit 0;; *) exit 1;; esac
fi
if [ "$#" -ge 4 ] && [ "$1" = -C ]; then
    case "$2" in */_rollback/demo-*) ;; *) exit 1;; esac
    if [ "$#" -eq 6 ] && [ "$3" = log ] && [ "$4" = --no-show-signature ] && [ "$5" = --format=%H ] && [ "$6" = --max-count=10001 ]; then
        printf '%s\\n' "$sha"
        exit 0
    fi
    if [ "$#" -eq 4 ] && [ "$3" = show ] && [ "$4" = "${sha}:.SRCINFO" ]; then
        printf 'pkgbase = demo\\npkgver = 1\\npkgrel = 1\\narch = any\\npkgname = demo\\n'
        exit 0
    fi
    if [ "$#" -eq 5 ] && [ "$3" = checkout ] && [ "$4" = --detach ] && [ "$5" = "$sha" ]; then
        printf 'pkgname=demo\\npkgver=1\\npkgrel=1\\narch=(any)\\n' > "$2/PKGBUILD"
        if [ "$OMG_AUR_REVIEW_PTY_MODE" = history-accept-rebuilt-archive ]; then
            printf 'pkgdesc="Inert historical release fixture"\\nlicense=(MIT)\\npackage() { install -Dm644 /dev/null "$pkgdir/usr/share/demo/empty"; }\\n' >> "$2/PKGBUILD"
        else
            printf 'package() { printf "intentional-history-fixture-failure\\\\n" >&2; return 1; }\\n' >> "$2/PKGBUILD"
        fi
        printf 'pkgbase = demo\\npkgver = 1\\npkgrel = 1\\narch = any\\npkgname = demo\\n' > "$2/.SRCINFO"
        exit 0
    fi
    exit 1
fi
[ "$#" -eq 6 ] && [ "$1" = clone ] && [ "$2" = --depth=1 ] && [ "$3" = --filter=blob:none ] && [ "$4" = -- ] && [ "$5" = https://aur.archlinux.org/demo.git ]
mkdir "$6"
printf 'pkgname=demo\\n' > "$6/PKGBUILD"
printf 'pkgbase = demo\\n' > "$6/.SRCINFO"
''')
os.chmod(os.path.join(fixture, 'git'), 0o700)
if mode == 'git-contract':
    try:
        checkout = os.path.join(fixture, '_rollback', 'demo-contract')
        os.makedirs(checkout)
        git = os.path.join(fixture, 'git')
        sha = '0123456789abcdef0123456789abcdef01234567'
        bounded_log = ['log', '--no-show-signature', '--format=%H', '--max-count=10001']
        commands = [
            (bounded_log, True),
            (['log', '--format=%H'], False),
            (bounded_log[:-1], False),
            (['log', '--format=%H', '--max-count=10001'], False),
            (bounded_log[:-1] + ['--max-count=10002'], False),
            (['show', sha + ':.SRCINFO'], True),
            (['show', 'fixture-commit:.SRCINFO'], False),
            (['checkout', '--detach', sha], True),
            (['checkout', '--detach', 'fixture-commit'], False),
        ]
        for arguments, accepted in commands:
            result = subprocess.run([git, '-C', checkout] + arguments,
                                    capture_output=True, timeout=5)
            if (result.returncode == 0) != accepted:
                raise RuntimeError('Git fixture contract mismatch for ' + repr(arguments) +
                                   ': status=' + str(result.returncode) +
                                   ' stderr=' + repr(result.stderr))
            if arguments == bounded_log and result.stdout != (sha + '\n').encode():
                raise RuntimeError('Git fixture must emit one full commit ID: ' + repr(result.stdout))
            if arguments == ['show', sha + ':.SRCINFO'] and b'pkgver = 1\n' not in result.stdout:
                raise RuntimeError('Git fixture must emit historical metadata: ' + repr(result.stdout))
        with open(os.path.join(checkout, 'PKGBUILD')) as recipe:
            if 'intentional-history-fixture-failure' not in recipe.read():
                raise RuntimeError('Git fixture must preserve the intentional build failure')
        print('GIT_FIXTURE_CONTRACT_PASSED ' + str(len(commands)) + ' commands')
    finally:
        shutil.rmtree(fixture)
    sys.exit(0)
pid, fd = pty.fork()
if pid == 0:
    os.environ['PATH'] = fixture + ':/usr/bin:/bin'
    if mode == 'history-accept-rebuilt-archive':
        os.environ['CARGO_PRIMARY_PACKAGE'] = '1'
        os.environ['OMG_DATA_DIR'] = fixture
        os.environ['OMG_SOCKET_PATH'] = os.path.join(fixture, 'absent.sock')
    os.execv(executable, [executable, '--exact', test_name, '--nocapture'])
approval = {
    'hardened': (b'n\n', b'REVIEW_DECLINED'),
    'history': (b'n\n', b'REVIEW_DECLINED'),
    'history-accept-failing-build': (b'y\n', b'HISTORY_BUILD_FAILED'),
    'history-accept-rebuilt-archive': (b'y\n', b'HISTORY_ARCHIVE_VERIFIED'),
}.get(mode)
output = bytearray()
sent = False
deadline = time.monotonic() + 45
status = None
try:
    while time.monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if readable:
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b''
            output.extend(chunk)
            if len(output) > 1024 * 1024:
                raise RuntimeError('review output exceeded limit')
            if approval and not sent and b'Build demo from this PKGBUILD?' in output:
                os.write(fd, approval[0])
                sent = True
        done, child_status = os.waitpid(pid, os.WNOHANG)
        if done:
            status = child_status
            while True:
                try:
                    chunk = os.read(fd, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > 1024 * 1024:
                    raise RuntimeError('review output exceeded limit')
            break
    else:
        raise RuntimeError('review child timed out')
    expected = approval[1] if approval else b'REVIEW_ACCEPTED'
    if (os.waitstatus_to_exitcode(status) != 0 or expected not in output or
            (approval and not sent) or
            (expected != b'REVIEW_DECLINED' and b'REVIEW_DECLINED' in output)):
        raise RuntimeError('review child failed or did not show the expected prompt')
finally:
    if status is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
    shutil.rmtree(fixture)
    sys.stdout.buffer.write(output)
"#;

pub(super) fn prepare_repository(fixture: &tempfile::TempDir) -> Result<PathBuf> {
    let repo = fixture.path().join("source");
    std::fs::create_dir(&repo)?;
    let pkgbuild = "pkgname=demo\npkgver=1\npkgrel=1\narch=(any)\npkgdesc='Historical release fixture'\nlicense=(MIT)\npkgver() { echo 2; }\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/demo/empty\"; }\n";
    let srcinfo = "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\npkgname = demo\n";
    std::fs::write(repo.join("PKGBUILD"), pkgbuild)?;
    std::fs::write(repo.join(".SRCINFO"), srcinfo)?;
    let git = crate::core::privilege::root_controlled_program_path("git")?;
    let run_git = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new(&git)
            .current_dir(&repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::ensure!(
            output.status.success(),
            "fixture git {args:?} failed: {stderr}"
        );
        Ok(())
    };
    run_git(&["init", "--quiet", "--template="])?;
    run_git(&["add", "--", "PKGBUILD", ".SRCINFO"])?;
    run_git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--quiet",
        "--message",
        "Historical package fixture",
    ])?;
    let git_config_path = fixture.path().join("gitconfig");
    let git_config = format!(
        "[url \"file://{}\"]\n\tinsteadOf = https://aur.archlinux.org/demo.git\n",
        repo.display(),
    );
    std::fs::write(&git_config_path, git_config)?;
    Ok(git_config_path)
}

pub(super) const DYNAMIC_VERSION_DRIVER: &str = r"
import errno, os, pty, select, signal, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])

output = bytearray()
approved = False
reaped = False
deadline = time.monotonic() + 25
try:
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 0.1)[0]:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not data:
            break
        output.extend(data)
        if len(output) > 1024 * 1024:
            raise RuntimeError('dynamic history fixture output exceeded limit')
        if not approved and b'Build demo from this PKGBUILD?' in output:
            os.write(fd, b'y\n')
            approved = True
    else:
        raise RuntimeError('dynamic history review timed out')
    _, status = os.waitpid(pid, 0)
    reaped = True
    if (os.waitstatus_to_exitcode(status) != 0 or not approved
            or b'Installing demo 2-1' not in output
            or b'HISTORY_DYNAMIC_VERSION_VERIFIED' not in output):
        raise RuntimeError('dynamic history review did not reach the approved install boundary')
finally:
    if not reaped:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
    sys.stdout.buffer.write(output)
";
