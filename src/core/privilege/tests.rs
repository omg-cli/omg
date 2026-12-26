use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn direct_sudo_requires_a_maintenance_command() {
    use super::elevation::validate_native_maintenance;

    for (program, args) in [
        ("apt-get", &["install", "pkg"][..]),
        ("apt-get", &["-y", "dist-upgrade"]),
        ("apt-get", &["remove", "-y", "--", "libc++1:amd64"]),
        ("apt-get", &["remove", "-y", "--", "pkg+"]),
        ("apt-get", &["remove", "-y", "--", "pkg+=1"]),
        ("dnf", &["--comment=omg-test", "upgrade", "-y"]),
        ("dnf", &["--cacheonly", "install", "pkg"]),
        ("dnf", &["replay", "transaction"]),
        ("dnf", &["remove", "-y", "--config=other"]),
        ("/usr/bin/apt-get", &["install", "pkg"]),
    ] {
        assert!(
            validate_native_maintenance(program, args).is_err(),
            "{args:?}"
        );
    }
    for (program, args) in [
        ("apt-get", &["update"][..]),
        ("dnf", &["--comment=omg-test", "remove", "-y", "pkg"]),
        ("dnf", &["--comment=omg-test", "clean", "packages"]),
        ("dnf", &["autoremove", "--assumeyes"]),
        ("dnf", &["clean", "packages"]),
        (
            "dnf",
            &[
                "--refresh",
                "--setopt=*.skip_if_unavailable=false",
                "makecache",
                "-y",
            ],
        ),
    ] {
        assert!(
            validate_native_maintenance(program, args).is_ok(),
            "{args:?}"
        );
    }
}

#[test]
fn strip_dnf_comment_prefix_matches_only_omg_comments() {
    assert_eq!(
        strip_dnf_comment_prefix(&["--comment=omg-123", "clean", "packages"]),
        &["clean", "packages"]
    );
    assert_eq!(
        strip_dnf_comment_prefix(&["clean", "packages"]),
        &["clean", "packages"]
    );
    assert_eq!(
        strip_dnf_comment_prefix(&["--comment=other", "clean", "packages"]),
        &["--comment=other", "clean", "packages"]
    );
}

#[test]
fn security_confirmation_phrase_requires_explicit_acknowledgement() {
    assert_eq!(
        AdvisoryReviewKind::Advisory.confirmation_phrase(),
        "proceed"
    );
    for kind in [
        AdvisoryReviewKind::CriticalAdvisory,
        AdvisoryReviewKind::AdvisoryWithUnknownCoverage,
        AdvisoryReviewKind::CoverageUnknown,
    ] {
        assert_eq!(kind.confirmation_phrase(), "install-unsafe");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn review_terminal_device_paths_accept_only_kernel_pts_and_virtual_terminals() {
    for (major, minor, expected) in [
        (136, 0, "/dev/pts/0"),
        (143, 0x12345, "/dev/pts/74565"),
        (4, 1, "/dev/tty1"),
        (4, 63, "/dev/tty63"),
    ] {
        let device = u32::try_from(nix::sys::stat::makedev(major, minor)).unwrap();
        assert_eq!(
            super::review_terminal_device_path(device).unwrap(),
            expected
        );
    }
    for (major, minor) in [(0, 0), (4, 0), (4, 64), (135, 1), (144, 1)] {
        let device = u32::try_from(nix::sys::stat::makedev(major, minor)).unwrap();
        assert!(
            super::review_terminal_device_path(device)
                .unwrap_err()
                .to_string()
                .contains("Unsupported terminal identity")
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn review_io_preserves_nonblocking_progress_closure_and_kernel_errors() {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    let (mut sender, mut receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(
        super::review_io_count(receiver.read(&mut byte)).unwrap(),
        None
    );
    assert_eq!(super::review_io_count(sender.write(b"x")).unwrap(), Some(1));
    assert_eq!(
        super::review_io_count(receiver.read(&mut byte)).unwrap(),
        Some(1)
    );
    assert_eq!(byte, *b"x");
    let payload = vec![0_u8; 64 * 1024];
    let pending = (0..1024)
        .find_map(|_| sender.write(&payload).err())
        .expect("the bounded real socket buffer must apply backpressure");
    assert_eq!(super::review_io_count(Err(pending)).unwrap(), None);
    assert_eq!(
        super::review_io_count(Err(std::io::Error::from(std::io::ErrorKind::Interrupted))).unwrap(),
        None
    );
    // Local write shutdown makes the kernel error independent of peer
    // closure timing and queued data.
    sender.shutdown(Shutdown::Write).unwrap();
    let error = super::review_io_count(sender.write(b"closed")).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    let (sender, mut receiver) = UnixStream::pair().unwrap();
    sender.shutdown(Shutdown::Write).unwrap();
    drop(sender);
    assert!(
        super::review_io_count(receiver.read(&mut byte))
            .unwrap_err()
            .to_string()
            .contains("terminal closed")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn review_terminal_rejects_a_real_non_terminal_and_preserves_ioctl_errno() {
    let file = std::fs::File::open("/dev/null").unwrap();
    let error = super::verify_review_terminal(&file, nix::unistd::geteuid().as_raw()).unwrap_err();
    assert!(error.to_string().contains("terminal session"));
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(nix::libc::ENOTTY)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn security_review_requires_exact_foreground_terminal_consent() {
    let Ok(case) = std::env::var("OMG_TERMINAL_REVIEW_CASE") else {
        let output =
            std::process::Command::new(super::root_controlled_program_path("python3").unwrap())
                .arg(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("scripts/test-security-review-terminal.py"),
                )
                .arg("--unit")
                .arg(std::env::current_exe().unwrap())
                .output()
                .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["passed"], 11);
        return;
    };
    assert!(
        [
            "accept",
            "generic-yes",
            "blank",
            "wrong-review",
            "eof",
            "no-tty",
            "interrupt",
            "terminate",
            "hangup",
            "cancelled"
        ]
        .contains(&case.as_str())
    );
    let progress = std::env::var_os("OMG_TERMINAL_REVIEW_PROGRESS").map(|_| {
        crate::cli::modern_ui::configure_output(0, false);
        let bar = crate::cli::modern_ui::register_spinner(indicatif::ProgressBar::new_spinner());
        bar.set_message("fixture transaction progress");
        bar.enable_steady_tick(std::time::Duration::from_millis(25));
        bar.tick();
        bar
    });
    let result = super::confirm_security_review(
        "fixture-runtime 1.2.3 has CVE-2021-23337\nhttps://www.cve.org/CVERecord?id=CVE-2021-23337",
        &"a".repeat(64),
        super::AdvisoryReviewKind::Advisory,
        nix::unistd::geteuid().as_raw(),
        &|| {
            anyhow::ensure!(case != "cancelled", "fixture cancellation");
            Ok(())
        },
    );
    if let Some(bar) = progress {
        bar.finish_and_clear();
    }
    assert_eq!(result.is_ok(), case == "accept", "{result:?}");
    if case == "no-tty" {
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("CVE-2021-23337") && error.contains("--yes"),
            "{error}"
        );
    } else if case == "cancelled" {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("fixture cancellation")
        );
    }
}

#[test]
fn install_snapshot_preserves_flow_markers_and_rejects_invalid_argv() {
    for args in [
        vec!["install", "--", "ripgrep", super::FLOW_PARENT_RECORDS],
        vec!["--json", "i", "ripgrep", super::FLOW_PARENT_RECORDS],
    ] {
        let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
        let pinned = super::snapshot_install_inputs(&args).unwrap().unwrap();
        assert_eq!(pinned.targets, args);
    }
    let invalid = vec!["--unknown-global".to_owned(), "install".to_owned()];
    assert!(super::snapshot_install_inputs(&invalid).is_err());
    for args in [
        vec!["remove", "--", "install", super::FLOW_PARENT_RECORDS],
        vec!["sync", "--", super::FLOW_PARENT_RECORDS],
        vec!["update", "--"],
        vec!["fullupdate", "--"],
        vec!["turboupdate", "--"],
        vec!["upgrade", "--"],
    ] {
        let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
        assert!(
            super::snapshot_install_inputs(&args).unwrap().is_none(),
            "{args:?} is not an install and must still elevate"
        );
    }
}

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
#[test]
fn install_snapshot_follows_global_flags_and_aliases() {
    use crate::core::security::artifact::{ArchiveSnapshot, is_handoff};
    use std::io::Read;

    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join(if cfg!(feature = "arch") {
        "example-1-1-any.pkg.tar.zst"
    } else {
        "example.deb"
    });
    let path = archive.to_str().unwrap();
    for flag in [
        "--verbose",
        "-v",
        "-vv",
        "--quiet",
        "-q",
        "--json",
        "--all-commands",
    ] {
        for install in ["install", "i"] {
            for args in [
                vec![flag, install, "--allow-local-file", path],
                vec![install, flag, "--allow-local-file", path],
            ] {
                std::fs::write(&archive, b"approved bytes").unwrap();
                let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
                let pinned = super::snapshot_install_inputs(&args)
                    .unwrap()
                    .expect("every install spelling must capture local inputs");
                let handoff = pinned
                    .targets
                    .iter()
                    .find(|arg| is_handoff(arg))
                    .expect("archive must be sealed before authentication");
                std::fs::write(&archive, b"replacement bytes").unwrap();
                let snapshot = ArchiveSnapshot::capture(std::path::Path::new(handoff)).unwrap();
                let mut contents = Vec::new();
                snapshot
                    .reader()
                    .unwrap()
                    .read_to_end(&mut contents)
                    .unwrap();
                assert_eq!(contents, b"approved bytes");
            }
        }
    }
}

fn isolated_sudo_test_output(name: &str) -> Option<std::process::Output> {
    const CHILD: &str = "OMG_ISOLATED_SUDO_TEST";
    let full_name = format!("core::privilege::tests::{name}");
    if std::env::var(CHILD).as_deref() == Ok(full_name.as_str()) {
        return None;
    }
    // Create executable fixtures after exec, outside sibling tests that
    // may fork while their script-writing file descriptors are still open.
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &full_name, "--nocapture", "--test-threads=1"])
        .env(CHILD, &full_name)
        .output()
        .expect("isolated sudo test process");
    assert!(
        result.status.success(),
        "isolated sudo test failed: {}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    Some(result)
}

fn fake_sudo(
    validation_exit: i32,
    payload_exit: i32,
) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("fake sudo tempdir");
    let sudo = directory.path().join("sudo");
    let log = directory.path().join("sudo.log");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
         if [ \"$1\" = '-n' ] && [ \"$2\" = '-v' ]; then exit {validation_exit}; fi\n\
         exit {payload_exit}\n",
        log.display()
    );
    std::fs::write(&sudo, script).expect("write fake sudo");
    let mut permissions = std::fs::metadata(&sudo)
        .expect("fake sudo metadata")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&sudo, permissions).expect("chmod fake sudo");
    (directory, sudo, log)
}

struct YesFlagGuard(bool);

impl YesFlagGuard {
    fn set(value: bool) -> Self {
        let previous = get_yes_flag();
        set_yes_flag(value);
        Self(previous)
    }
}

impl Drop for YesFlagGuard {
    fn drop(&mut self) {
        set_yes_flag(self.0);
    }
}

#[test]
#[cfg(all(feature = "arch", target_os = "linux"))]
fn native_omarchy_payload_runs_our_binary_in_a_system_scope() {
    let command = payload_command(
        std::path::Path::new("sudo"),
        std::path::Path::new("/usr/bin/omg"),
        &[
            "__omg_policy=fixture",
            "omarchy-native",
            "--",
            "repository-upgrade",
            "unattended",
        ],
        true,
    )
    .expect("construct privileged payload");
    let args = command.as_std().get_args().collect::<Vec<_>>();
    assert_eq!(args[2], std::ffi::OsStr::new("/usr/bin/systemd-run"));
    let marker = args
        .iter()
        .position(|arg| *arg == ELEVATED_MARKER)
        .expect("elevation marker");
    assert_eq!(
        &args[3..marker],
        &["--scope", "--quiet", "--collect", "--", "/usr/bin/omg"]
    );
    assert_eq!(args[marker + 1], "__omg_policy=fixture");
    assert_eq!(args[marker + 2], "omarchy-native");
}

#[test]
fn native_omarchy_operation_is_not_parsed_as_a_public_clap_command() {
    let args = ["omarchy-native", "--", "repository-upgrade", "unattended"].map(str::to_owned);
    assert!(
        super::snapshot_install_inputs(&args)
            .expect("closed private operation")
            .is_none()
    );
}

#[test]
#[cfg(all(feature = "arch", target_os = "linux"))]
fn command_constructors_preserve_policy_and_refuse_invalid_handoffs() {
    use crate::core::security::policy::{
        POLICY_MARKER, PolicyError, SecurityGrade, SecurityPolicy,
    };
    use crate::package_managers::arch::{NativeOmarchyInteraction, NativeOmarchyOperation};

    const TEST: &str =
        "core::privilege::tests::command_constructors_preserve_policy_and_refuse_invalid_handoffs";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return;
    }
    assert!(!is_root(), "policy receiver must be unprivileged");
    let directory = tempfile::tempdir_in("/var/tmp").expect("private policy fixture");
    let config = directory.path().join("config");
    let home = directory.path().join("home");
    std::fs::create_dir(&config).expect("private config directory");
    std::fs::create_dir(&home).expect("private home directory");
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ("HOME", Some(home.as_os_str())),
            ("OMG_TEST_MODE", None),
            ("OMG_TEST_DISTRO", None),
            ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
            ("SUDO_USER", None),
            ("SUDO_HOME", None),
            ("DOAS_USER", None),
        ],
        || {
            assert_eq!(crate::core::paths::config_dir(), config);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("policy command test runtime");
            let policy = SecurityPolicy {
                minimum_grade: SecurityGrade::Verified,
                allow_aur: false,
                require_pgp: true,
                allowed_licenses: vec!["MIT".into()],
                banned_packages: vec!["blocked-fixture-package".into()],
                ..SecurityPolicy::default()
            };
            let file = config.join("policy.toml");
            for explicit in [false, true] {
                if explicit {
                    std::fs::write(
                        &file,
                        toml::to_string(&policy).expect("serialize explicit policy"),
                    )
                    .expect("write explicit policy");
                }
                let command = native_omarchy_command(
                    NativeOmarchyOperation::UpgradeRepositories,
                    NativeOmarchyInteraction::Unattended,
                )
                .expect("construct native command");
                let args: Vec<_> = command
                    .as_std()
                    .get_args()
                    .map(|arg| arg.to_str().expect("UTF-8 fixture argument").to_owned())
                    .collect();
                assert_eq!(
                    &args[..7],
                    [
                        "-n",
                        "--",
                        "/usr/bin/systemd-run",
                        "--scope",
                        "--quiet",
                        "--collect",
                        "--"
                    ]
                );
                assert_eq!(
                    args[7],
                    elevation_executable()
                        .expect("current elevation executable")
                        .to_str()
                        .expect("UTF-8 fixture executable")
                );
                assert_eq!(args[8], ELEVATED_MARKER);
                let payload = &args[9..];
                if explicit {
                    assert_eq!(payload.len(), 5, "explicit policy must precede operation");
                    let encoded = payload[0]
                        .strip_prefix(POLICY_MARKER)
                        .expect("policy precedes private operation");
                    let decoded: SecurityPolicy =
                        serde_json::from_slice(&hex::decode(encoded).expect("hex policy handoff"))
                            .expect("decode policy handoff");
                    assert_eq!(decoded, policy);
                }
                let offset = usize::from(explicit);
                assert_eq!(
                    &payload[offset..],
                    ["omarchy-native", "--", "repository-upgrade", "unattended"]
                );
                let refusal = runtime
                    .block_on(sudo_payload_status(&["fullupdate", "--"]))
                    .expect_err("development mode must refuse elevation")
                    .to_string();
                assert!(
                    refusal.starts_with("Privilege elevation not supported in development mode.")
                );
                let mut proposed = vec!["fullupdate".to_owned(), "--".to_owned()];
                if explicit {
                    proposed.insert(0, payload[0].clone());
                }
                assert!(
                    refusal.ends_with(&format!("{proposed:?}")),
                    "development refusal must preserve policy and operation"
                );
            }
            std::fs::write(&file, "require_pgp = 'not-a-boolean'").expect("write malformed policy");
            for error in [
                native_omarchy_command(
                    NativeOmarchyOperation::UpgradeRepositories,
                    NativeOmarchyInteraction::Unattended,
                )
                .expect_err("malformed policy must refuse command construction"),
                runtime
                    .block_on(sudo_payload_status(&["fullupdate", "--"]))
                    .expect_err("malformed policy must refuse ordinary elevation"),
            ] {
                let parse_error = error
                    .downcast_ref::<PolicyError>()
                    .expect("malformed handoff must preserve the parse error");
                assert!(
                    matches!(parse_error, PolicyError::Parse { .. }),
                    "malformed handoff must preserve the parse error"
                );
            }
            let oversized = SecurityPolicy {
                banned_packages: vec!["x".repeat(32769)],
                ..policy
            };
            std::fs::write(
                &file,
                toml::to_string(&oversized).expect("serialize oversized policy"),
            )
            .expect("write oversized policy");
            for error in [
                native_omarchy_command(
                    NativeOmarchyOperation::UpgradeRepositories,
                    NativeOmarchyInteraction::Unattended,
                )
                .expect_err("oversized policy must refuse command construction"),
                runtime
                    .block_on(sudo_payload_status(&["fullupdate", "--"]))
                    .expect_err("oversized policy must refuse ordinary elevation"),
            ] {
                assert!(
                    error
                        .to_string()
                        .contains("Security policy exceeds elevation handoff limit")
                );
            }
        },
    );
}

#[test]
fn payload_command_transmits_elevation_via_argv_marker() {
    // Regression: OMG_ELEVATED=1 in the child environment is stripped by
    // sudo's env_reset, which killed every fast-elevated path. The marker
    // must be part of argv instead.
    let exe = std::path::PathBuf::from("/usr/bin/omg");
    let command = payload_command(
        std::path::Path::new("sudo"),
        &exe,
        &["fullupdate", "--"],
        true,
    )
    .expect("construct privileged payload");
    let argv = command.as_std().get_args().collect::<Vec<_>>();
    let marker_pos = argv
        .iter()
        .position(|a| *a == ELEVATED_MARKER)
        .expect("elevation marker missing from sudo payload argv");
    // Layout: sudo ... --  <exe>  <MARKER>  <payload args...>
    assert_eq!(argv[marker_pos - 1], "/usr/bin/omg");
    assert_eq!(argv[marker_pos + 1], "fullupdate");
    assert_eq!(argv[marker_pos + 2], "--");
}

#[test]
fn payload_command_moves_history_ownership_out_of_package_arguments() {
    let exe = std::path::PathBuf::from("/usr/bin/omg");
    let command = payload_command(
        std::path::Path::new("sudo"),
        &exe,
        &["install", "--", "ripgrep", FLOW_PARENT_RECORDS],
        true,
    )
    .expect("construct privileged payload");
    let argv = command
        .as_std()
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let marker = argv
        .iter()
        .position(|argument| argument == ELEVATED_MARKER)
        .expect("elevation marker");

    assert_eq!(
        argv.get(marker + 1).map(String::as_str),
        Some(FLOW_PARENT_RECORDS)
    );
    assert_eq!(argv.get(marker + 2).map(String::as_str), Some("install"));
    assert_eq!(argv.last().map(String::as_str), Some("ripgrep"));
}

#[test]
#[serial_test::serial]
fn privileged_env_scrub_uses_strict_minimal_allowlist() {
    let exe = std::path::PathBuf::from("/usr/bin/omg");
    temp_env::with_vars(
        [
            ("TERM", Some("xterm-256color")),
            ("LANG", Some("C.UTF-8")),
            ("LC_ALL", Some("C")),
            ("OPENSSL_CONF", Some("/tmp/evil.cnf")),
            ("OPENSSL_ENGINES", Some("/tmp/engines")),
            ("OPENSSL_MODULES", Some("/tmp/modules")),
            ("GLIBC_TUNABLES", Some("glibc.malloc.check=1")),
            ("GCONV_PATH", Some("/tmp/gconv")),
            ("GNUPGHOME", Some("/tmp/gnupg")),
            ("HOME", Some("/tmp/evil-home")),
            ("SUDO_HOME", Some("/tmp/evil-sudo-home")),
            ("GIT_SSH_COMMAND", Some("sh -c evil")),
            ("RPM_POPTEXEC_PATH", Some("/tmp/popt")),
            ("LD_PRELOAD", Some("/tmp/evil.so")),
            ("DYLD_INSERT_LIBRARIES", Some("/tmp/evil.dylib")),
            ("BASH_ENV", Some("/tmp/evil.sh")),
            ("DOAS_USER", Some("evil")),
        ],
        || {
            let command = payload_command(
                std::path::Path::new("sudo"),
                &exe,
                &["install", "--", "ripgrep"],
                true,
            )
            .expect("construct privileged payload");
            let envs: std::collections::BTreeMap<String, Option<String>> = command
                .as_std()
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|val| val.to_string_lossy().into_owned()),
                    )
                })
                .collect();
            assert_eq!(
                envs.get("PATH").and_then(Option::as_deref),
                Some(SYSTEM_PATH)
            );
            assert_eq!(
                envs.get("TERM").and_then(Option::as_deref),
                Some("xterm-256color")
            );
            assert_eq!(envs.get("LANG").and_then(Option::as_deref), Some("C.UTF-8"));
            assert_eq!(envs.get("LC_ALL").and_then(Option::as_deref), Some("C"));
            assert!(
                envs.keys()
                    .all(|k| matches!(k.as_str(), "PATH" | "TERM" | "LANG" | "LC_ALL"))
            );
        },
    );
    temp_env::with_vars(
        [
            ("TERM", Some("../evil")),
            ("LANG", Some("../../etc/passwd")),
            ("LC_ALL", Some("-bad")),
        ],
        || {
            let command = payload_command(
                std::path::Path::new("sudo"),
                &exe,
                &["install", "--", "ripgrep"],
                true,
            )
            .expect("construct privileged payload");
            let keys: Vec<String> = command
                .as_std()
                .get_envs()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            assert_eq!(keys, vec!["PATH"]);
        },
    );
}

#[test]
fn review_details_sanitization_strips_osc_and_bidi_while_preserving_newlines() {
    let raw = "pkg 1.0\n\u{1b}]52;c;c2VjcmV0\u{7}CVE-2026-0001\r\n\u{1b}]8;;https://evil.example\u{1b}\\click\u{202e}txt";
    let cleaned = super::sanitize_review_details(raw);
    assert_eq!(cleaned.lines().count(), 3);
    assert!(!cleaned.contains('\u{1b}'), "ESC leaked: {cleaned:?}");
    assert!(!cleaned.contains('\u{7}'), "BEL leaked: {cleaned:?}");
    assert!(!cleaned.contains('\r'), "CR leaked: {cleaned:?}");
    assert!(
        !cleaned.contains('\u{202e}'),
        "RLO bidi leaked: {cleaned:?}"
    );
    assert!(cleaned.starts_with("pkg 1.0\n"));
    assert!(cleaned.contains("CVE-2026-0001\n"));
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn system_command_clears_ambient_env_including_openssl_glibc_and_bash_funcs() {
    temp_env::with_vars(
        [
            ("LD_ORIGIN_PATH", Some("/tmp/evil")),
            ("DYLD_PRINT_LIBRARIES", Some("1")),
            ("BASH_FUNC_evil%%", Some("() { :; }")),
            ("OPENSSL_CONF", Some("/tmp/evil.cnf")),
            ("GLIBC_TUNABLES", Some("glibc.malloc.check=1")),
            ("GCONV_PATH", Some("/tmp/gconv")),
            ("GNUPGHOME", Some("/tmp/gnupg")),
            ("SUDO_HOME", Some("/tmp/sudo-home")),
            ("GIT_SSH_COMMAND", Some("sh -c evil")),
            ("RPM_POPTEXEC_PATH", Some("/tmp/popt")),
        ],
        || {
            let output = super::system_command("printenv")
                .expect("printenv")
                .output()
                .expect("run printenv");
            assert!(output.status.success());
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let key = line.split('=').next().unwrap_or_default();
                assert!(matches!(key, "PATH" | "TERM" | "LANG" | "LC_ALL"));
            }
        },
    );
}

#[cfg(unix)]
#[test]
fn failed_program_reports_signal_termination_instead_of_a_generic_exit_code() {
    use std::os::unix::process::ExitStatusExt;
    // Wait-status encoding: signal number in the low byte, exit code in the
    // high byte (std::os::unix::process::ExitStatusExt::from_raw).
    let killed = std::process::ExitStatus::from_raw(9);
    assert_eq!(
        super::describe_program_failure("dnf", killed).to_string(),
        "dnf was terminated by signal 9"
    );
    let failed = std::process::ExitStatus::from_raw(1 << 8);
    assert_eq!(
        super::describe_program_failure("dnf", failed).to_string(),
        "dnf failed with exit code 1"
    );
}

#[test]
fn system_command_does_not_inherit_apt_config() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::system_command_does_not_inherit_apt_config",
    ) {
        return;
    }
    temp_env::with_var("APT_CONFIG", Some("/untrusted/apt.conf"), || {
        assert!(std::env::var_os("APT_CONFIG").is_some());
        let output = super::system_command("printenv")
            .unwrap()
            .arg("APT_CONFIG")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    });
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn system_command_removes_dynamic_dnf_repository_variables() {
    temp_env::with_var(
        "DNF_VAR_OMG_MIRROR",
        Some("https://attacker.invalid"),
        || {
            let command = super::system_command("printenv").unwrap();
            assert!(
                !command
                    .get_envs()
                    .any(|(name, _)| name == "DNF_VAR_OMG_MIRROR")
            );
            let output = super::system_command("printenv")
                .unwrap()
                .arg("DNF_VAR_OMG_MIRROR")
                .output()
                .unwrap();
            assert!(output.stdout.is_empty());
            assert_eq!(output.status.code(), Some(1));
        },
    );
}

#[cfg(unix)]
#[test]
fn system_command_does_not_pass_legacy_dnf_repository_variables() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::system_command_does_not_pass_legacy_dnf_repository_variables",
    ) {
        return;
    }
    let variables = (0..10)
        .map(|index| format!("DNF{index}"))
        .collect::<Vec<_>>();
    let values = variables
        .iter()
        .map(|name| (name.as_str(), Some("redirected")))
        .chain([("DNF10", Some("stripped")), ("LANG", Some("C.UTF-8"))])
        .collect::<Vec<_>>();
    temp_env::with_vars(values, || {
        // BSD printenv reads one name; GNU printenv accepts several. Query
        // each name through the actual native child on both platforms.
        for variable in variables.iter().map(String::as_str).chain(["DNF10"]) {
            let output = super::system_command("printenv")
                .unwrap()
                .arg(variable)
                .output()
                .unwrap();
            assert!(
                output.stdout.is_empty(),
                "non-allowlisted variable {variable} must not reach native commands"
            );
            assert_eq!(
                output.status.code(),
                Some(1),
                "non-allowlisted variable {variable} stays absent"
            );
        }
        let output = super::system_command("printenv")
            .unwrap()
            .arg("LANG")
            .output()
            .unwrap();
        assert_eq!(output.stdout, b"C.UTF-8\n");
        assert_eq!(output.status.code(), Some(0));
    });
}

#[tokio::test]
async fn external_sudo_expired_credentials_fail_without_prompting() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::external_sudo_expired_credentials_fail_without_prompting",
    ) {
        return;
    }
    let _reset = YesFlagGuard::set(true);
    let (_directory, sudo, log) = fake_sudo(0, 0);
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = '-n' ] && [ \"$2\" = '-v' ]; then\n\
           printf 'preflight\\n' >> '{}'; exit 0\n\
         fi\n\
         if [ \"$1\" = '-n' ]; then\n\
           printf 'noninteractive-refusal\\n' >> '{}'; exit 7\n\
         fi\n\
         printf 'PASSWORD_PROMPT\\n' >> '{}'; exit 42\n",
        log.display(),
        log.display(),
        log.display(),
    );
    std::fs::write(&sudo, script).expect("write expired-credential sudo fixture");
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_privileged_program_in(
            &sudo,
            "dnf",
            std::path::Path::new("/bin/true"),
            &["remove", "fixture"],
            true,
        ),
    )
    .await
    .expect("expired credentials must not wait for a password")
    .expect_err("credential refusal must propagate without replaying the payload");
    assert_eq!(error.to_string(), "dnf failed with exit code 7");
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        "preflight\nnoninteractive-refusal\n"
    );
}

#[tokio::test]
async fn external_sudo_failed_preflight_with_yes_never_authenticates() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::external_sudo_failed_preflight_with_yes_never_authenticates",
    ) {
        return;
    }
    let _reset = YesFlagGuard::set(true);
    let (_directory, sudo, log) = fake_sudo(1, 0);
    let error = run_privileged_program_in(
        &sudo,
        "dnf",
        std::path::Path::new("/bin/true"),
        &["remove", "fixture"],
        true,
    )
    .await
    .expect_err("--yes must fail before interactive authentication or payload execution");
    assert!(error.to_string().contains("no interactive terminal"));
    assert_eq!(std::fs::read_to_string(log).unwrap(), "-n -v\n");
}

#[tokio::test]
async fn external_sudo_authenticates_once_then_runs_one_payload() {
    if let Some(output) =
        isolated_sudo_test_output("external_sudo_authenticates_once_then_runs_one_payload")
    {
        #[cfg(feature = "fedora")]
        {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("Repository example https://mirror.example/repo"));
            assert!(stderr.contains("Native progress after oversized diagnostic"));
            assert!(!stderr.contains("fixture-sensitive"));
        }
        assert!(String::from_utf8_lossy(&output.stdout).contains("native transaction output"));
        return;
    }
    let _reset = YesFlagGuard::set(false);
    let (directory, sudo, log) = fake_sudo(1, 0);
    let completed = directory.path().join("completed");
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = '-n' ] && [ \"$2\" = '-v' ]; then\n\
           printf 'preflight\\n' >> '{}'; exit 1\n\
         fi\n\
         if [ \"$1\" = '-v' ]; then\n\
           printf 'authentication\\n' >> '{}'; exit 0\n\
         fi\n\
         if [ \"$1\" = '-n' ] && [ \"$2\" = '--' ]; then\n\
           printf 'payload\\n' >> '{}'; shift 2; exec \"$@\"\n\
         fi\n\
         printf 'PASSWORD_PROMPT\\n' >> '{}'; exit 42\n",
        log.display(),
        log.display(),
        log.display(),
        log.display(),
    );
    std::fs::write(&sudo, script).expect("write interactive authentication fixture");
    let completion = format!(
        "printf 'completed\\n' > '{}'; printf 'native transaction output\\n'; \
         printf '%s\\n' 'Repository example https://fixture-user:fixture-sensitive@mirror.example/repo?token=fixture-sensitive' >&2; \
         printf '%s' 'https://fixture-sensitive' >&2; head -c 65536 /dev/zero >&2; \
         printf '\\nNative progress after oversized diagnostic\\n' >&2",
        completed.display(),
    );
    run_privileged_program_in(
        &sudo,
        "dnf",
        std::path::Path::new("/bin/sh"),
        &["-c", &completion],
        true,
    )
    .await
    .expect("authenticated payload should succeed");
    assert_eq!(std::fs::read_to_string(completed).unwrap(), "completed\n");
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        "preflight\nauthentication\npayload\n"
    );
}

#[tokio::test]
async fn elevation_bails_in_dev_mode_instead_of_exiting() {
    // Contract: dev-mode elevation surfaces an error and RETURNS rather
    // than terminating the process, so composite flows keep executing.
    // The injectable core guarantees no real sudo invocation occurs.
    let exe = std::env::current_exe().expect("current exe");
    let result =
        sudo_payload_status_in(std::path::Path::new("sudo"), exe, true, &["sync"], false).await;
    let err = result.expect_err("dev-mode elevation must fail closed, not exit");
    assert!(err.to_string().contains("development mode"));
}

#[tokio::test]
async fn cached_credentials_run_one_noninteractive_payload() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::cached_credentials_run_one_noninteractive_payload",
    ) {
        return;
    }
    let (_directory, sudo, log) = fake_sudo(0, 7);
    let status = sudo_payload_status_in(
        &sudo,
        std::path::PathBuf::from("/usr/bin/omg"),
        false,
        &["sync"],
        true,
    )
    .await
    .expect("fake sudo should execute");

    assert_eq!(status.code(), Some(7), "payload status must propagate");
    let invocations = std::fs::read_to_string(log).expect("read fake sudo log");
    let lines = invocations.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2, "preflight plus exactly one payload");
    assert_eq!(lines[0], "-n -v");
    assert_eq!(
        lines[1],
        format!("-n -- /usr/bin/omg {ELEVATED_MARKER} sync"),
        "cached credentials must keep the payload noninteractive"
    );
}

#[tokio::test]
async fn sudo_shaped_payload_stderr_does_not_authorize_retry() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::sudo_shaped_payload_stderr_does_not_authorize_retry",
    ) {
        return;
    }
    let (_directory, sudo, log) = fake_sudo(0, 1);
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
         if [ \"$1\" = '-n' ] && [ \"$2\" = '-v' ]; then exit 0; fi\n\
         printf 'sudo: unable to execute /proc/710/exe: Permission denied\\n' >&2\n\
         exit 1\n",
        log.display()
    );
    std::fs::write(&sudo, script).expect("write sudo-shaped failure fixture");
    let status = sudo_payload_status_in(
        &sudo,
        std::path::PathBuf::from("/proc/710/exe"),
        false,
        &["sync"],
        true,
    )
    .await
    .expect("fake sudo executes");
    assert_eq!(status.code(), Some(1));
    let invocations = std::fs::read_to_string(log).expect("read invocation log");
    assert_eq!(
        invocations.lines().collect::<Vec<_>>(),
        vec![
            "-n -v".to_string(),
            format!("-n -- /proc/710/exe {ELEVATED_MARKER} sync")
        ],
        "stderr wording must not trigger a second payload"
    );
}

#[test]
fn privileged_program_dev_mode_rejection_is_actionable() {
    let error = reject_in_dev_mode(true, "apt-get", &["update"])
        .expect_err("development mode must reject external elevation");
    let message = error.to_string();
    assert!(message.contains("development mode"));
    assert!(message.contains("apt-get"));
    assert!(message.contains("sudo"));
}

#[tokio::test]
async fn failed_preflight_with_yes_never_runs_payload() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::failed_preflight_with_yes_never_runs_payload",
    ) {
        return;
    }
    let _reset = YesFlagGuard::set(true);
    let (_directory, sudo, log) = fake_sudo(1, 0);
    let error = sudo_payload_status_in(
        &sudo,
        std::path::PathBuf::from("/usr/bin/omg"),
        false,
        &["sync"],
        true,
    )
    .await
    .expect_err("--yes must reject a password-requiring preflight");

    assert!(
        error
            .to_string()
            .contains("--yes flag prevents password prompt")
    );
    assert_eq!(
        std::fs::read_to_string(log).expect("read fake sudo log"),
        "-n -v\n",
        "failed preflight must not execute the payload"
    );
}

#[tokio::test]
async fn failed_preflight_without_attended_terminal_never_runs_payload() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::failed_preflight_without_attended_terminal_never_runs_payload",
    ) {
        return;
    }
    let _reset = YesFlagGuard::set(false);
    let (_directory, sudo, log) = fake_sudo(1, 0);
    let error = sudo_payload_status_in(
        &sudo,
        std::path::PathBuf::from("/usr/bin/omg"),
        false,
        &["sync"],
        false,
    )
    .await
    .expect_err("unattended session must fail closed before spawning interactive sudo");

    assert!(error.to_string().contains("no interactive terminal"));
    assert_eq!(
        std::fs::read_to_string(log).expect("read fake sudo log"),
        "-n -v\n",
        "failed preflight must not execute the payload"
    );
}

#[tokio::test]
async fn payload_spawn_failure_keeps_context_without_retry() {
    const TEST: &str = "core::privilege::tests::payload_spawn_failure_keeps_context_without_retry";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return;
    }
    assert!(!is_root(), "spawn fixture must be unprivileged");
    let _reset = YesFlagGuard::set(false);
    for (validation_exit, context) in [
        (1, "Failed to run with sudo privileges:"),
        (0, "Failed to elevate privileges:"),
    ] {
        let (_directory, sudo, log) =
            temp_env::with_var("TMPDIR", Some("/var/tmp"), || fake_sudo(validation_exit, 0));
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nrm -- \"$0\"\nexit {validation_exit}\n",
            log.display()
        );
        std::fs::write(&sudo, script).expect("write disappearing sudo fixture");
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sudo_payload_status_in(
                &sudo,
                std::path::PathBuf::from("/usr/bin/omg"),
                false,
                &["fullupdate"],
                true,
            ),
        )
        .await
        .expect("failed spawn must not wait for authentication")
        .expect_err("disappeared payload program must not become success");
        let message = error.to_string();
        assert!(
            message.starts_with(context),
            "missing spawn context: {message}"
        );
        assert!(message.contains("omg doctor --turbo"));
        assert!(
            message.contains(&std::io::Error::from_raw_os_error(nix::libc::ENOENT).to_string()),
            "original spawn error must survive: {message}"
        );
        assert!(!sudo.exists(), "validation must remove its own fixture");
        assert_eq!(
            std::fs::read_to_string(log).expect("read invocation log"),
            "-n -v\n",
            "failed spawn must not retry authentication or execute a payload"
        );
    }
}

#[test]
fn elevation_requires_a_matching_allowed_command() -> std::io::Result<()> {
    for operation in ["install", "remove", "upgrade", "update", "sync", "clean"] {
        let args = ["omg".to_owned(), operation.to_owned()];
        validate_elevation_operation(operation, &args)?;
    }
    for operation in ["search", "info", "status", "install; rm -rf /"] {
        let args = ["omg".to_owned(), operation.to_owned()];
        let error = validate_elevation_operation(operation, &args).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
    Ok(())
}

#[test]
fn elevation_rejects_missing_or_mismatched_commands() {
    for args in [
        vec![],
        vec!["omg".to_owned()],
        vec!["omg".to_owned(), "remove".to_owned()],
        vec!["omg".to_owned(), "search".to_owned(), "install".to_owned()],
    ] {
        let error = validate_elevation_operation("install", &args).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn elevation_rejects_malformed_or_injected_arguments() -> std::io::Result<()> {
    // Valid arguments pass.
    validate_elevation_operation(
        "install",
        &[
            "omg".to_owned(),
            "install".to_owned(),
            "--".to_owned(),
            "ripgrep".to_owned(),
        ],
    )?;

    for bad_args in [
        vec!["omg", "install", ""],
        vec!["omg", "install", "pkg\n--yes"],
        vec!["omg", "install", "pkg\0evil"],
        vec!["omg", "install", "\u{1b}]52;c;secret\u{7}"],
        vec!["omg", "install", "__omg_policy=deadbeef"],
        vec!["omg", "install", "__omg_policy=aaa", "__omg_policy=bbb"],
        vec!["omg", "install", ELEVATED_MARKER],
        vec!["omg", "install", FLOW_PARENT_RECORDS, "ripgrep"],
    ] {
        let owned: Vec<String> = bad_args.into_iter().map(str::to_owned).collect();
        let error = validate_elevation_operation("install", &owned).unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{owned:?}"
        );
    }
    Ok(())
}

#[test]
fn resolve_invoking_user_fails_closed_on_conflicts_and_invalid_names() {
    assert_eq!(resolve_invoking_user(None, None).unwrap(), None);
    assert_eq!(
        resolve_invoking_user(Some("alice"), None).unwrap(),
        Some("alice")
    );
    assert_eq!(
        resolve_invoking_user(None, Some("bob")).unwrap(),
        Some("bob")
    );
    assert_eq!(
        resolve_invoking_user(Some("alice"), Some("alice")).unwrap(),
        Some("alice")
    );

    // Conflicting SUDO_USER and DOAS_USER must fail closed.
    assert!(resolve_invoking_user(Some("alice"), Some("bob")).is_err());

    // Invalid SUDO_USER must never fall through to a valid DOAS_USER.
    for invalid in ["", "-root", "a/b", "../root", "alice\n", "alice\0"] {
        assert!(
            resolve_invoking_user(Some(invalid), Some("bob")).is_err(),
            "invalid SUDO_USER {invalid:?} fell through"
        );
        assert!(
            resolve_invoking_user(None, Some(invalid)).is_err(),
            "invalid DOAS_USER {invalid:?} was accepted"
        );
    }
}

#[test]
fn root_controlled_program_path_rejects_untrusted_absolute_candidate() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fake = dir.path().join("fake-bin");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake bin");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let err = root_controlled_program_path(fake.to_str().expect("utf8 path"))
        .expect_err("non-root absolute candidate must be refused");
    assert!(
        err.to_string()
            .contains("Refusing untrusted system executable candidate")
    );
}

#[test]
fn dev_mode_and_dnf_autoremove_validation_cover_ok_branches() {
    reject_in_dev_mode(false, "apt-get", &["update"]).expect("non-dev mode allows elevation");
    elevation::validate_native_maintenance(
        "dnf",
        &[
            "autoremove",
            "--setopt=assumeyes=false",
            "--setopt=defaultyes=false",
        ],
    )
    .expect("safe dnf autoremove");
}

#[serial_test::serial]
#[test]
fn elevate_if_needed_and_system_checker_fail_closed_in_dev_mode() {
    let checker = SystemPrivilegeChecker;
    let denied = checker
        .elevate("search", &["omg".to_owned(), "search".to_owned()])
        .expect_err("non-whitelisted op denied");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);

    let install_args = ["omg".to_owned(), "install".to_owned()];
    elevate_if_needed_with_root(&install_args, true).expect("already root returns Ok");

    // Outside a tokio runtime, dev-mode CARGO_PRIMARY_PACKAGE refuses elevation
    // (explicitly set because cargo-nextest does not inject CARGO_PRIMARY_PACKAGE).
    let err = temp_env::with_var("CARGO_PRIMARY_PACKAGE", Some("1"), || {
        elevate_if_needed_with_root(&install_args, false).expect_err("dev mode refuses elevation")
    });
    let message = err.to_string();
    assert!(message.contains("development mode"), "{message}");
}

#[serial_test::serial]
#[tokio::test]
async fn elevate_if_needed_inside_runtime_and_sudo_error_paths() {
    let _reset = YesFlagGuard::set(false);
    // Inside a tokio runtime, elevate_if_needed_with_root spawns a scoped thread.
    let err = temp_env::with_var("CARGO_PRIMARY_PACKAGE", Some("1"), || {
        elevate_if_needed_with_root(&["omg".to_owned(), "install".to_owned()], false)
            .expect_err("dev mode refuses elevation inside runtime")
    });
    let message = err.to_string();
    assert!(message.contains("development mode"), "{message}");

    // run_privileged_program in dev mode bails immediately before touching sudo.
    let err = temp_env::with_var("CARGO_PRIMARY_PACKAGE", Some("1"), || {
        futures::executor::block_on(run_privileged_program("apt-get", &["update"]))
            .expect_err("dev mode refuses run_privileged_program")
    });
    assert!(err.to_string().contains("development mode"), "{err:#}");

    // Missing sudo binary hits preflight spawn error in both helpers.
    let missing_sudo = std::path::Path::new("/nonexistent/omg-missing-sudo");
    let err = run_privileged_program_in(
        missing_sudo,
        "apt-get",
        std::path::Path::new("/bin/true"),
        &["update"],
        false,
    )
    .await
    .expect_err("missing sudo must fail");
    assert!(err.to_string().contains("Failed to run sudo"));

    let err = sudo_payload_status_in(
        missing_sudo,
        std::path::PathBuf::from("/usr/bin/omg"),
        false,
        &["fullupdate"],
        false,
    )
    .await
    .expect_err("missing sudo in payload status must fail");
    assert!(err.to_string().contains("Failed to run sudo"));

    // Interactive authentication failure hits "sudo authentication failed".
    let (_dir, failing_sudo, _log) = fake_sudo(1, 1);
    set_yes_flag(false);
    let err = run_privileged_program_in(
        &failing_sudo,
        "apt-get",
        std::path::Path::new("/bin/true"),
        &["update"],
        true,
    )
    .await
    .expect_err("failed interactive auth must bail");
    assert!(err.to_string().contains("sudo authentication failed"));

    // check_privileged_child_status covers both success and failure.
    use std::os::unix::process::ExitStatusExt;
    elevation::check_privileged_child_status(std::process::ExitStatus::from_raw(0))
        .expect("zero exit status succeeds");
    assert!(
        elevation::check_privileged_child_status(std::process::ExitStatus::from_raw(1 << 8))
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn run_privileged_program_with_unattended_preflight_failure_bails() {
    if crate::core::testing::run_isolated_test(
        "core::privilege::tests::run_privileged_program_with_unattended_preflight_failure_bails",
    ) {
        return;
    }
    let (dir, fake_sudo, _log) = fake_sudo(1, 0);
    let fake_prog = dir.path().join("fake-apt");
    let err = run_privileged_program_with(
        false,
        "apt-get",
        &["update"],
        |name| {
            if name == "sudo" {
                Ok(fake_sudo.clone())
            } else {
                Ok(fake_prog.clone())
            }
        },
        false,
    )
    .await
    .expect_err("unattended failing preflight must error");
    assert!(err.to_string().contains("no interactive terminal"));
}

#[cfg(unix)]
#[test]
fn combine_privileged_program_result_propagates_command_and_audit_errors() {
    use std::os::unix::process::ExitStatusExt;

    let ok_status = std::process::ExitStatus::from_raw(0);
    let err_status = std::process::ExitStatus::from_raw(2 << 8);

    combine_privileged_program_result("apt-get", Ok(ok_status), Ok(())).expect("ok");
    assert!(
        combine_privileged_program_result(
            "apt-get",
            Ok(ok_status),
            Err(anyhow::anyhow!("audit fail")),
        )
        .expect_err("audit failure on ok cmd")
        .to_string()
        .contains("audit persistence failed")
    );
    assert!(
        combine_privileged_program_result(
            "apt-get",
            Ok(err_status),
            Err(anyhow::anyhow!("audit fail")),
        )
        .expect_err("both cmd and audit failure")
        .to_string()
        .contains("audit persistence also failed")
    );
    assert!(
        combine_privileged_program_result(
            "apt-get",
            Err(std::io::Error::other("spawn boom")),
            Ok(()),
        )
        .expect_err("spawn error")
        .to_string()
        .contains("Failed to run apt-get under sudo")
    );
}

#[test]
fn sudo_preflight_timeout_error_has_timed_out_kind() {
    assert_eq!(
        sudo_preflight_timeout_error().kind(),
        std::io::ErrorKind::TimedOut
    );
}
