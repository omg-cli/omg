use semver::Version;

use crate::core::env::distro::Distro;

use super::*;

#[test]
fn update_requires_newer_semver_precedence_unless_forced() {
    let current = Version::parse("1.2.3+build.2").unwrap();
    for raw in ["1.2.3", "1.2.3+build.2", "1.2.3+build.3"] {
        let target = Version::parse(raw).unwrap();
        assert!(!should_install(&current, &target, false).unwrap());
        assert!(should_install(&current, &target, true).unwrap());
    }
    let older = Version::parse("1.2.3-rc.1").unwrap();
    assert!(should_install(&current, &older, false).is_err());
    assert!(should_install(&current, &older, true).unwrap());
    assert!(should_install(&older, &current, false).unwrap());
}

#[cfg(unix)]
#[test]
fn apt_release_selection_matches_installer_filesystem_cases() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        arch: String,
        libraries: std::collections::BTreeMap<String, String>,
        suffix: Option<String>,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/apt-release-selection.json"
    ))
    .unwrap();
    for distro in [Distro::Debian, Distro::Ubuntu] {
        for case in &cases {
            let root = tempfile::tempdir().unwrap();
            let library_dir = root.path().join("usr/lib/x86_64-linux-gnu");
            fs::create_dir_all(&library_dir).unwrap();
            for (major, kind) in &case.libraries {
                let library = library_dir.join(format!("libapt-pkg.so.{major}"));
                match kind.as_str() {
                    "file" => fs::write(&library, b"library fixture").unwrap(),
                    "directory" => fs::create_dir(&library).unwrap(),
                    "symlink" | "dangling" => {
                        let target = format!("libapt-pkg.so.{major}.0");
                        if kind == "symlink" {
                            fs::write(library_dir.join(&target), b"library fixture").unwrap();
                        }
                        std::os::unix::fs::symlink(target, &library).unwrap();
                    }
                    _ => panic!("unknown fixture kind {kind}"),
                }
            }
            let expected = match case.suffix.as_deref() {
                Some("legacy") if distro == Distro::Debian => Some("linux-debian"),
                Some("legacy") => Some("linux-ubuntu"),
                Some("debian-trixie") => Some("linux-debian-trixie"),
                None => None,
                Some(other) => panic!("unknown expected suffix {other}"),
            };
            assert_eq!(
                release_target(distro, &case.arch, root.path()).map(|(_, target)| target),
                expected,
                "{} on {distro:?}",
                case.name
            );
        }
    }
}

#[cfg(unix)]
fn write_version_probe(path: &std::path::Path, body: &str) {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "/bin/cat > \"$1\"", "write-version-probe"])
        .arg(path)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = writer.stdin.take().unwrap();
    input
        .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
        .unwrap();
    drop(input);
    let output = writer.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "probe fixture writer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn update_preflight_preserves_pair_on_candidate_failure() {
    for (cli_body, daemon_body, expected) in [
        (
            "echo 'missing libapt-pkg.so.6.0' >&2; exit 127",
            "echo 'omgd 1.2.3'",
            "missing libapt-pkg.so.6.0",
        ),
        (
            "echo 'omg 1.2.3'",
            "echo 'daemon loader failure' >&2; exit 127",
            "daemon loader failure",
        ),
        (
            "echo 'omg 1.2.2'",
            "echo 'omgd 1.2.3'",
            "does not report omg 1.2.3",
        ),
        (
            "echo 'omg 1.2.3'",
            "echo 'omgd 1.2.2'",
            "does not report omgd 1.2.3",
        ),
        (
            "printf '%5000s' x",
            "echo 'omgd 1.2.3'",
            "version probe output exceeds",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let candidates = root.path().join("candidates");
        let installed = root.path().join("installed");
        fs::create_dir(&candidates).unwrap();
        fs::create_dir(&installed).unwrap();
        let cli = candidates.join("omg");
        let daemon = candidates.join("omgd");
        write_version_probe(&cli, cli_body);
        write_version_probe(&daemon, daemon_body);
        fs::write(installed.join("omg"), b"previous cli").unwrap();
        fs::write(installed.join("omgd"), b"previous daemon").unwrap();
        let error = install_checked_update_pair(
            &cli,
            &daemon,
            &installed.join("omg"),
            &Version::new(1, 2, 3),
            std::time::Duration::from_secs(2),
        )
        .await
        .expect_err("unusable pair must not be installed");
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(fs::read(installed.join("omg")).unwrap(), b"previous cli");
        assert_eq!(
            fs::read(installed.join("omgd")).unwrap(),
            b"previous daemon"
        );
        assert!(!installed.join(".omg-self-update.lock").exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn update_preflight_installs_matching_pair() {
    let root = tempfile::tempdir().unwrap();
    let cli = root.path().join("candidate-cli");
    let daemon = root.path().join("candidate-daemon");
    write_version_probe(&cli, "echo 'omg 1.2.3'");
    write_version_probe(&daemon, "echo 'omgd 1.2.3'");
    let installed = root.path().join("omg");
    fs::write(&installed, b"previous cli").unwrap();
    fs::write(root.path().join("omgd"), b"previous daemon").unwrap();
    // Match production: extraction/replacement runs on a blocking worker
    // while the active runtime drives the bounded asynchronous probes.
    let (candidate_cli, candidate_daemon, destination) =
        (cli.clone(), daemon.clone(), installed.clone());
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(install_checked_update_pair(
            &candidate_cli,
            &candidate_daemon,
            &destination,
            &Version::new(1, 2, 3),
            std::time::Duration::from_secs(2),
        ))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(fs::read(&installed).unwrap(), fs::read(&cli).unwrap());
    assert_eq!(
        fs::read(root.path().join("omgd")).unwrap(),
        fs::read(&daemon).unwrap()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn extracted_update_pair_passes_preflight_and_installs_with_safe_modes() {
    use std::os::unix::fs::PermissionsExt;

    // Other parallel fixtures spawn probe children while writing files.
    // Run this extraction-to-execution boundary without inherited writable
    // candidate descriptors from an unrelated fork in the test harness.
    const NAME: &str = "cli::self_update::tests::extracted_update_pair_passes_preflight_and_installs_with_safe_modes";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }

    const ARCHIVE: &str = "omg-v1.2.3-x86_64-linux-fedora.tar.gz";
    const CLI: &[u8] = b"#!/bin/sh\nprintf 'omg 1.2.3\\n'\n";
    const DAEMON: &[u8] = b"#!/bin/sh\nprintf 'omgd 1.2.3\\n'\n";
    for prefix in ["", "omg-v1.2.3-x86_64-linux-fedora/"] {
        let cli_name = format!("{prefix}omg");
        let daemon_name = format!("{prefix}omgd");
        let bytes = gzip_bytes(&update_test_tar_with_mode(
            &[(&cli_name, CLI), (&daemon_name, DAEMON)],
            0o7777,
        ));
        let root = tempfile::tempdir().unwrap();
        let extracted = root.path().join("extracted");
        let installed = root.path().join("installed");
        fs::create_dir(&extracted).unwrap();
        fs::create_dir(&installed).unwrap();
        fs::write(installed.join("omg"), b"previous cli").unwrap();
        fs::write(installed.join("omgd"), b"previous daemon").unwrap();
        let (cli, daemon) = extract_update_pair(&bytes, &extracted, ARCHIVE).unwrap();
        let (candidate_cli, candidate_daemon, destination) =
            (cli.clone(), daemon.clone(), installed.join("omg"));
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(install_checked_update_pair(
                &candidate_cli,
                &candidate_daemon,
                &destination,
                &Version::new(1, 2, 3),
                std::time::Duration::from_secs(2),
            ))
        })
        .await
        .unwrap()
        .expect("the extracted Fedora archive must pass executable preflight");
        for (candidate, destination, content) in [
            (&cli, installed.join("omg"), CLI),
            (&daemon, installed.join("omgd"), DAEMON),
        ] {
            assert_eq!(fs::read(&destination).unwrap(), content);
            for path in [candidate.as_path(), destination.as_path()] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o7777,
                    0o755,
                    "archive permission bits must not affect {path:?}"
                );
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn update_preflight_rejects_missing_linked_and_unexecutable_candidates() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    for case in [
        "missing",
        "directory",
        "symlink",
        "permission",
        "invalid-format",
    ] {
        let root = tempfile::tempdir().unwrap();
        let cli = root.path().join("candidate-cli");
        let daemon = root.path().join("candidate-daemon");
        write_version_probe(&cli, "echo 'omg 1.2.3'");
        let expected = match case {
            "missing" => "Missing omgd update candidate",
            "directory" => {
                fs::create_dir(&daemon).unwrap();
                "omgd update candidate is not a regular file"
            }
            "symlink" => {
                symlink(&cli, &daemon).unwrap();
                "omgd update candidate is not a regular file"
            }
            "permission" => {
                write_version_probe(&daemon, "echo 'omgd 1.2.3'");
                fs::set_permissions(&daemon, fs::Permissions::from_mode(0o644)).unwrap();
                "Failed to execute omgd version probe"
            }
            "invalid-format" => {
                fs::write(&daemon, b"not an executable format").unwrap();
                fs::set_permissions(&daemon, fs::Permissions::from_mode(0o755)).unwrap();
                // Linux rejects the spawn with ENOEXEC; macOS may invoke
                // the text through /bin/sh and return exit 127 instead.
                "omgd version probe"
            }
            _ => unreachable!(),
        };
        let installed = root.path().join("omg");
        fs::write(&installed, b"previous cli").unwrap();
        fs::write(root.path().join("omgd"), b"previous daemon").unwrap();
        let error = install_checked_update_pair(
            &cli,
            &daemon,
            &installed,
            &Version::new(1, 2, 3),
            std::time::Duration::from_secs(2),
        )
        .await
        .expect_err("invalid candidate must preserve the installed pair");
        assert!(format!("{error:#}").contains(expected), "{case}: {error:#}");
        assert_eq!(fs::read(&installed).unwrap(), b"previous cli");
        assert_eq!(
            fs::read(root.path().join("omgd")).unwrap(),
            b"previous daemon"
        );
        assert!(!root.path().join(".omg-self-update.lock").exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn update_preflight_timeout_reaps_child_before_returning() {
    let root = tempfile::tempdir().unwrap();
    let cli = root.path().join("candidate-cli");
    let daemon = root.path().join("candidate-daemon");
    let pid_file = root.path().join("probe.pid");
    write_version_probe(
        &cli,
        &format!("echo $$ > '{}'; exec sleep 30", pid_file.display()),
    );
    write_version_probe(&daemon, "echo 'omgd 1.2.3'");
    let installed = root.path().join("omg");
    fs::write(&installed, b"previous cli").unwrap();
    fs::write(root.path().join("omgd"), b"previous daemon").unwrap();
    let error = install_checked_update_pair(
        &cli,
        &daemon,
        &installed,
        &Version::new(1, 2, 3),
        std::time::Duration::from_secs(1),
    )
    .await
    .expect_err("hung probe must refuse installation");
    assert!(
        format!("{error:#}").contains("omg version probe timed out"),
        "{error:#}"
    );
    let pid = fs::read_to_string(pid_file)
        .unwrap()
        .trim()
        .parse::<i32>()
        .unwrap();
    assert_eq!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
        Err(nix::errno::Errno::ESRCH)
    );
    assert_eq!(fs::read(&installed).unwrap(), b"previous cli");
    assert_eq!(
        fs::read(root.path().join("omgd")).unwrap(),
        b"previous daemon"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn update_preflight_rejects_and_reaps_forked_descendant() {
    let root = tempfile::tempdir().unwrap();
    let cli = root.path().join("candidate-cli");
    let daemon = root.path().join("candidate-daemon");
    let pid_file = root.path().join("descendant.pid");
    let heartbeat = root.path().join("descendant.heartbeat");
    write_version_probe(
        &cli,
        &format!(
            "(while :; do printf x >> '{}'; sleep 0.01; done) >/dev/null 2>&1 & \
             echo $! > '{}'; while [ ! -s '{}' ]; do :; done; echo 'omg 1.2.3'",
            heartbeat.display(),
            pid_file.display(),
            heartbeat.display()
        ),
    );
    write_version_probe(&daemon, "echo 'omgd 1.2.3'");
    let installed = root.path().join("omg");
    fs::write(&installed, b"previous cli").unwrap();
    fs::write(root.path().join("omgd"), b"previous daemon").unwrap();

    let error = install_checked_update_pair(
        &cli,
        &daemon,
        &installed,
        &Version::new(1, 2, 3),
        std::time::Duration::from_secs(2),
    )
    .await
    .expect_err("a probe that leaves descendants must refuse installation");
    assert!(
        format!("{error:#}").contains("omg version probe left descendant processes running"),
        "{error:#}"
    );
    let pid = fs::read_to_string(pid_file)
        .unwrap()
        .trim()
        .parse::<i32>()
        .unwrap();
    let before = fs::metadata(&heartbeat).unwrap().len();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let after = fs::metadata(&heartbeat).unwrap().len();
    if after != before {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    assert_eq!(
        after, before,
        "forked descendant kept running after its process group was killed"
    );
    assert_eq!(fs::read(&installed).unwrap(), b"previous cli");
    assert_eq!(
        fs::read(root.path().join("omgd")).unwrap(),
        b"previous daemon"
    );
}

#[test]
fn release_signer_cutover_has_no_cross_namespace_fallback() {
    for tag in ["v0.1.220", "v0.1.221"] {
        assert_eq!(attestation_repository(tag).unwrap(), "PyRo1121/omg");
    }
    for tag in ["v0.1.222", "v0.1.222-rc.1", "v0.2.0", "v1.0.0"] {
        assert_eq!(attestation_repository(tag).unwrap(), "omg-cli/omg");
    }
    for tag in ["0.1.221", "v0.1.221/other", "v01.1.221", "v0.1.221\n"] {
        assert!(attestation_repository(tag).is_err());
    }
}

#[tokio::test]
async fn attestation_rejects_an_invalid_tag_before_tool_lookup() {
    let error = verify_attestation(std::path::Path::new("unused-archive"), "../release")
        .await
        .expect_err("invalid release tag must refuse attestation");
    assert_eq!(error.to_string(), "Invalid release tag");
}

#[cfg(unix)]
#[test]
fn attestation_helper_rejects_writable_files_and_symlink_namespaces() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let helper = root.join("gh");
    fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(trusted_attestation_helper(&helper), Some(helper.clone()));
    let link = root.join("gh-link");
    symlink(&helper, &link).unwrap();
    assert_eq!(trusted_attestation_helper(&link), Some(link.clone()));
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(trusted_attestation_helper(&helper).is_none());
    assert!(trusted_attestation_helper(&link).is_none());
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(trusted_attestation_helper(&helper).is_none());
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&helper, shared.join("gh")).unwrap();
    assert!(trusted_attestation_helper(&shared.join("gh")).is_none());
}

#[cfg(unix)]
#[test]
fn elevated_verifier_rejects_another_users_helper() {
    if !crate::core::is_root() {
        eprintln!("[omg-skip] elevated verifier ownership test requires root");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir_in("/var/tmp").unwrap();
    let helper = temp.path().canonicalize().unwrap().join("gh");
    fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(trusted_attestation_helper(&helper), Some(helper.clone()));
    nix::unistd::chown(&helper, Some(nix::unistd::Uid::from_raw(65534)), None).unwrap();
    assert!(trusted_attestation_helper(&helper).is_none());
}

#[test]
fn parse_version_accepts_v_prefix_and_surrounding_whitespace() {
    let expected = Version::new(1, 2, 3);
    assert_eq!(
        parse_version("1.2.3").expect("bare semver must parse"),
        expected
    );
    assert_eq!(
        parse_version("v1.2.3").expect("v-prefixed semver must parse"),
        expected
    );
    assert_eq!(
        parse_version("  1.2.3\n").expect("whitespace must be trimmed"),
        expected
    );
    assert_eq!(
        parse_version("v1.2.3-rc.1+b5").expect("pre-release must parse"),
        Version::parse("1.2.3-rc.1+b5").expect("baseline pre-release")
    );
}

#[test]
fn parse_version_rejects_malformed_and_hostile_input() {
    for raw in [
        "",
        "v",
        "vv1.2.3",
        "not-a-version",
        "1.2",
        "1.2.3.4",
        "1.2.3/../../evil",
        "1.2.3?redirect=x",
        "https://evil.example/1.2.3",
    ] {
        assert!(
            parse_version(raw).is_err(),
            "input {raw:?} must not parse as a version"
        );
    }
}

#[test]
fn latest_version_parses_bare_semver_marker_text() {
    let expected = Version::new(1, 2, 3);
    assert_eq!(
        LatestVersion::parse("1.2.3")
            .expect("bare semver must parse")
            .into_version(),
        expected
    );
    assert_eq!(
        LatestVersion::parse("  1.2.3\n")
            .expect("surrounding whitespace must be tolerated")
            .into_version(),
        expected
    );
    assert_eq!(
        LatestVersion::parse("1.2.3-rc.1+b5")
            .expect("pre-release must parse")
            .into_version(),
        Version::parse("1.2.3-rc.1+b5").expect("baseline pre-release")
    );
}

#[test]
fn latest_version_rejects_malformed_and_hostile_marker_bodies() {
    for raw in [
        "",
        "   \n\n",
        "v1.2.3",
        "V1.2.3",
        "not-a-version",
        "1.2",
        "1.2.3.4",
        "1.2.3/../../evil",
        "https://evil.example/1.2.3",
    ] {
        assert!(
            LatestVersion::parse(raw).is_err(),
            "marker body {raw:?} must be rejected"
        );
    }
}

#[test]
fn latest_version_rejects_marker_bodies_beyond_the_byte_bound() {
    let padded = format!("1.2.3\n{}", " ".repeat(MAX_LATEST_VERSION_BYTES));
    assert!(padded.len() > MAX_LATEST_VERSION_BYTES);
    assert!(LatestVersion::parse(&padded).is_err());
}

#[test]
fn release_artifact_names_match_the_github_release_asset_contract() {
    let artifact = ReleaseArtifact {
        version: Version::parse("1.2.3").expect("baseline version"),
        arch: "x86_64",
        target: "linux-arch",
    };
    assert_eq!(
        artifact.object_name(),
        "omg-v1.2.3-x86_64-linux-arch.tar.gz"
    );
    assert_eq!(
        artifact.archive_url(),
        "https://releases.omg.latham.cloud/omg-v1.2.3-x86_64-linux-arch.tar.gz"
    );
}

#[test]
fn release_artifact_names_include_pre_release_and_build_metadata() {
    let artifact = ReleaseArtifact {
        version: Version::parse("1.2.3-rc.1+b5").expect("baseline pre-release"),
        arch: "aarch64",
        target: "darwin",
    };
    assert_eq!(
        artifact.object_name(),
        "omg-v1.2.3-rc.1+b5-aarch64-darwin.tar.gz"
    );
}

#[test]
fn parse_checksum_accepts_sha256sum_sidecar_format() {
    let digest = "a".repeat(64);
    let body = format!("{digest}  omg-v1.2.3-x86_64-linux-arch.tar.gz\n");
    assert_eq!(
        parse_checksum(&body).expect("sha256sum format must parse"),
        digest
    );
}

#[test]
fn parse_checksum_accepts_crlf_and_uppercase_hex() {
    let body = format!(
        "{}  omg-v1.2.3-x86_64-linux-arch.tar.gz.sha256...\r\n",
        "B".repeat(64)
    );
    assert_eq!(
        parse_checksum(&body).expect("Get-FileHash format must parse"),
        "b".repeat(64)
    );
}

#[test]
fn parse_checksum_skips_leading_blank_lines() {
    let digest = "c".repeat(64);
    let body = format!("\n\n  \n{digest}  omg.tar.gz\n");
    assert_eq!(
        parse_checksum(&body).expect("blank lines must be skipped"),
        digest
    );
}

#[test]
fn parse_checksum_rejects_invalid_payloads() {
    for body in ["", "   \n\n", "no digest field long enough to matter here"] {
        assert!(
            parse_checksum(body).is_err(),
            "sidecar body {body:?} must be rejected"
        );
    }
    assert!(
        parse_checksum(&"g".repeat(64)).is_err(),
        "non-hex characters must be rejected"
    );
    assert!(
        parse_checksum(&format!("{}  omg.tar.gz", "a".repeat(63))).is_err(),
        "truncated digests must be rejected"
    );
}

#[test]
fn download_size_accepts_the_limit_and_rejects_larger_payloads() {
    assert!(check_download_size(MAX_DOWNLOAD_BYTES, 0).is_ok());
    assert!(check_download_size(MAX_DOWNLOAD_BYTES - 1, 1).is_ok());
    let over = check_download_size(MAX_DOWNLOAD_BYTES, 1).expect_err("over limit must fail");
    assert!(over.to_string().contains("256 MiB size cap"));
    assert!(check_download_size(usize::MAX, 1).is_err());
}

#[test]
fn release_target_matches_ci_artifact_names() {
    let linux_arch = "x86_64";
    let root = tempfile::tempdir().unwrap();
    let library_dir = root.path().join("usr/lib/x86_64-linux-gnu");
    fs::create_dir_all(&library_dir).unwrap();
    fs::write(library_dir.join("libapt-pkg.so.6.0"), b"library fixture").unwrap();
    let select = |distro| release_target(distro, linux_arch, root.path());
    assert_eq!(select(Distro::Arch), Some((linux_arch, "linux-arch")));
    assert_eq!(select(Distro::Debian), Some((linux_arch, "linux-debian")));
    assert_eq!(select(Distro::Ubuntu), Some((linux_arch, "linux-ubuntu")));
    assert_eq!(select(Distro::Fedora), Some((linux_arch, "linux-fedora")));
    assert_eq!(select(Distro::MacOS), None);
    assert_eq!(
        release_target(Distro::MacOS, "aarch64", root.path()),
        Some(("aarch64", "darwin"))
    );
    assert_eq!(select(Distro::Unknown), None);
    assert_eq!(release_target(Distro::Arch, "aarch64", root.path()), None);
    assert_eq!(release_target(Distro::Fedora, "aarch64", root.path()), None);
}

#[test]
fn install_binary_stages_replacement_in_destination_directory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source_dir = temp.path().join("download");
    let destination_dir = temp.path().join("bin");
    std::fs::create_dir_all(&source_dir).expect("source dir");
    std::fs::create_dir_all(&destination_dir).expect("destination dir");
    let source = source_dir.join("omg");
    let destination = destination_dir.join("omg");
    std::fs::write(&source, b"new binary").expect("source");
    std::fs::write(&destination, b"old binary").expect("destination");

    #[cfg(unix)]
    let mut previous_reader = std::fs::File::open(&destination).expect("open old binary");

    let daemon = source_dir.join("omgd");
    fs::write(&daemon, b"new daemon").unwrap();
    install_update_pair(&source, &daemon, &destination).expect("install pair");
    assert_eq!(
        fs::read(destination_dir.join("omgd")).unwrap(),
        b"new daemon"
    );

    assert_eq!(
        std::fs::read(&destination).expect("installed"),
        b"new binary"
    );
    assert_eq!(
        std::fs::read(&source).expect("source remains"),
        b"new binary"
    );
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt;

        let mut previous_contents = Vec::new();
        previous_reader
            .read_to_end(&mut previous_contents)
            .expect("read previously opened binary");
        assert_eq!(
            previous_contents, b"old binary",
            "replacement must preserve the contents seen by existing readers",
        );
        assert_eq!(
            std::fs::metadata(destination)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
}

pub(super) fn update_test_tar_with_mode(entries: &[(&str, &[u8])], mode: u32) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        builder
            .append_data(&mut header, name, *content)
            .expect("append tar entry");
    }
    builder.into_inner().expect("finish tar")
}

pub(super) fn update_test_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    update_test_tar_with_mode(entries, 0o755)
}

pub(super) fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(raw).expect("gzip tar");
    encoder.finish().expect("finish gzip")
}

pub(super) fn http_response(status: &str, content_length: usize, body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    raw.extend_from_slice(body);
    raw
}

pub(super) async fn serve_responses(
    responses: Vec<Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
    let server = tokio::spawn(async move {
        for response in responses {
            let (mut stream, _) = listener.accept().await.expect("accept connection");
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await.expect("read request");
            stream.write_all(&response).await.expect("write response");
            stream.shutdown().await.expect("shutdown stream");
        }
    });
    (base_url, server)
}

#[test]
fn gzip_finalization_rejects_invalid_update_streams() {
    let mut raw = update_test_tar(&[("omg", b"cli"), ("omgd", b"daemon")]);
    raw.resize(raw.len() + 64 * 1024, 0);
    let valid = gzip_bytes(&raw);
    let control = tempfile::tempdir().expect("control directory");
    extract_update_binaries(&valid, control.path(), "update.tar.gz")
        .expect("valid gzip stages the update");
    assert_eq!(fs::read(control.path().join("omg")).expect("cli"), b"cli");
    assert_eq!(
        fs::read(control.path().join("omgd")).expect("daemon"),
        b"daemon"
    );
    let mut crc = valid.clone();
    let crc_offset = crc.len() - 8;
    crc[crc_offset] ^= 1;
    let mut size = valid.clone();
    let size_offset = size.len() - 1;
    size[size_offset] ^= 1;
    let mut truncated = valid.clone();
    truncated.truncate(truncated.len() - 8);
    let mut extra_member = valid;
    extra_member.extend_from_slice(&crc);
    for (name, bytes) in [
        ("crc", crc),
        ("size", size),
        ("truncated", truncated),
        ("extra-member", extra_member),
    ] {
        let stage = tempfile::tempdir().expect("private stage");
        assert!(
            extract_update_binaries(&bytes, stage.path(), "update.tar.gz").is_err(),
            "invalid update gzip {name} must be rejected"
        );
    }
}

pub(super) fn update_test_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    gzip_bytes(&update_test_tar(entries))
}

/// Rewrite the first entry name of a raw tar archive, recomputing the
/// header checksum. The safe builder API refuses `..` names, but hostile
/// archives in the wild are not built with it.
fn retarget_first_entry(raw: &mut [u8], name: &[u8]) {
    assert!(name.len() < 100, "entry name must fit the tar name field");
    raw[0..100].fill(0);
    raw[0..name.len()].copy_from_slice(name);
    raw[148..156].fill(b' ');
    let checksum: u32 = raw[0..512].iter().map(|byte| u32::from(*byte)).sum();
    let encoded = format!("{checksum:06o}\0 ");
    raw[148..156].copy_from_slice(encoded.as_bytes());
}

#[test]
fn update_extraction_stages_daemon_from_same_archive() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let bytes = update_test_archive(&[("omg", b"new cli"), ("omgd", b"new daemon")]);
    extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz")
        .expect("extract pair");
    assert_eq!(
        fs::read(tmp.path().join("omgd")).expect("daemon staged"),
        b"new daemon"
    );
}

#[test]
fn update_pair_requires_both_binaries_before_installation() {
    for entries in [
        vec![("omg", b"cli".as_slice())],
        vec![("omgd", b"daemon".as_slice())],
    ] {
        let tmp = tempfile::tempdir().expect("temp dir");
        let bytes = update_test_archive(&entries);
        assert!(extract_update_pair(&bytes, tmp.path(), "release.tar.gz").is_err());
    }
}

#[test]
fn update_pair_rejects_a_daemon_left_over_from_another_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let daemon = tmp.path().join("omgd");
    fs::write(&daemon, b"stale").unwrap();
    let bytes = update_test_archive(&[("omg", b"new cli")]);
    let error = extract_update_pair(&bytes, tmp.path(), "release.tar.gz").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("did not contain an 'omgd' binary")
    );
    assert_eq!(fs::read(daemon).unwrap(), b"stale");
}

#[test]
fn update_pair_accepts_matching_flat_and_wrapped_layouts() {
    for prefix in ["", "release/"] {
        let tmp = tempfile::tempdir().expect("temp dir");
        let cli_name = format!("{prefix}omg");
        let daemon_name = format!("{prefix}omgd");
        let bytes = update_test_archive(&[(&cli_name, b"cli"), (&daemon_name, b"daemon")]);
        let (cli, daemon) =
            extract_update_pair(&bytes, tmp.path(), "release.tar.gz").expect("pair");
        assert_eq!(fs::read(cli).expect("cli"), b"cli");
        assert_eq!(fs::read(daemon).expect("daemon"), b"daemon");
    }
}

#[test]
fn update_pair_rejects_duplicate_daemon_and_mixed_layouts() {
    for entries in [
        vec![
            ("omg", b"cli".as_slice()),
            ("omgd", b"one".as_slice()),
            ("omgd", b"two".as_slice()),
        ],
        vec![
            ("omg", b"cli".as_slice()),
            ("release/omgd", b"daemon".as_slice()),
        ],
        vec![
            ("omg", b"cli".as_slice()),
            ("omgd", b"daemon".as_slice()),
            ("release/omg", b"other".as_slice()),
        ],
    ] {
        let tmp = tempfile::tempdir().expect("temp dir");
        assert!(
            extract_update_pair(&update_test_archive(&entries), tmp.path(), "release.tar.gz")
                .is_err()
        );
    }
}

#[test]
fn update_pair_rejects_daemon_link_and_directory_entries() {
    for entry_type in [
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Directory,
    ] {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_link_name("omg").expect("link name");
        header.set_cksum();
        builder
            .append_data(&mut header, "omgd", std::io::empty())
            .expect("entry");
        let bytes = gzip_bytes(&builder.into_inner().expect("tar"));
        let tmp = tempfile::tempdir().expect("temp dir");
        assert!(extract_update_binaries(&bytes, tmp.path(), "release.tar.gz").is_err());
    }
}

#[cfg(unix)]
fn pair_fixture(
    old_daemon: bool,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let tmp = tempfile::tempdir().expect("temp dir");
    let cli = tmp.path().join("new-omg");
    let daemon = tmp.path().join("new-omgd");
    let bin = tmp.path().join("bin");
    fs::create_dir(&bin).expect("bin");
    fs::write(&cli, b"new cli").expect("cli");
    fs::write(&daemon, b"new daemon").expect("daemon");
    fs::write(bin.join("omg"), b"old cli").expect("old cli");
    if old_daemon {
        fs::write(bin.join("omgd"), b"old daemon").expect("old daemon");
    }
    (tmp, cli, daemon, bin.join("omg"))
}

#[test]
#[cfg(unix)]
fn update_pair_installs_both_including_previously_missing_daemon() {
    use std::os::unix::fs::PermissionsExt;
    for old_daemon in [true, false] {
        let (_tmp, cli, daemon, destination) = pair_fixture(old_daemon);
        install_update_pair(&cli, &daemon, &destination).expect("update pair");
        assert_eq!(fs::read(&destination).expect("installed cli"), b"new cli");
        let daemon = destination.with_file_name("omgd");
        assert_eq!(fs::read(&daemon).expect("installed daemon"), b"new daemon");
        for path in [&destination, &daemon] {
            assert_eq!(
                fs::metadata(path).expect("metadata").permissions().mode() & 0o777,
                0o755
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn update_pair_staging_failure_preserves_both_installed_files() {
    let (_tmp, cli, daemon, destination) = pair_fixture(true);
    fs::remove_file(&cli).expect("missing CLI payload");
    assert!(install_update_pair(&cli, &daemon, &destination).is_err());
    assert_eq!(fs::read(&destination).expect("cli"), b"old cli");
    assert_eq!(
        fs::read(destination.with_file_name("omgd")).expect("daemon"),
        b"old daemon"
    );
}

#[test]
#[cfg(unix)]
fn daemon_replacement_failure_leaves_cli_inode_intact() {
    use std::os::unix::fs::MetadataExt;

    let (_tmp, cli, daemon, destination) = pair_fixture(true);
    let original = fs::metadata(&destination).unwrap();
    let result = install_update_pair_with(&cli, &daemon, &destination, |staged, path| {
        persist_update_binary(staged, path)?;
        anyhow::bail!("injected daemon sync failure")
    });
    assert!(result.is_err());
    assert_eq!(fs::metadata(&destination).unwrap().ino(), original.ino());
    assert_eq!(
        fs::read(destination.with_file_name("omgd")).unwrap(),
        b"old daemon"
    );
}

#[test]
#[cfg(unix)]
fn update_pair_restores_both_after_second_replace_or_sync_failure() {
    for old_daemon in [true, false] {
        for fail_after_rename in [true, false] {
            let (_tmp, cli, daemon, destination) = pair_fixture(old_daemon);
            let mut count = 0;
            let result = install_update_pair_with(&cli, &daemon, &destination, |staged, path| {
                count += 1;
                if count == 2 {
                    if fail_after_rename {
                        persist_update_binary(staged, path)?;
                    }
                    anyhow::bail!("injected replacement/sync failure");
                }
                persist_update_binary(staged, path)
            });
            assert!(
                format!("{:#}", result.expect_err("must fail"))
                    .contains("previous OMG binaries restored")
            );
            assert_eq!(fs::read(&destination).expect("cli restored"), b"old cli");
            let path = destination.with_file_name("omgd");
            if old_daemon {
                assert_eq!(fs::read(path).expect("daemon restored"), b"old daemon");
            } else {
                assert!(!path.exists());
            }
        }
    }
}

#[test]
#[cfg(unix)]
fn update_pair_rejects_concurrent_updater_and_symlink_destination() {
    let (tmp, cli, daemon, destination) = pair_fixture(true);
    let lock = fs::File::create(destination.with_file_name(".omg-self-update.lock")).expect("lock");
    lock.try_lock().expect("hold lock");
    assert!(
        format!(
            "{:#}",
            install_update_pair(&cli, &daemon, &destination).expect_err("locked")
        )
        .contains("Another self-update")
    );
    drop(lock);
    let target = tmp.path().join("unrelated");
    fs::write(&target, b"untouched").expect("target");
    fs::remove_file(destination.with_file_name("omgd")).expect("remove daemon");
    std::os::unix::fs::symlink(&target, destination.with_file_name("omgd")).expect("symlink");
    assert!(install_update_pair(&cli, &daemon, &destination).is_err());
    assert_eq!(fs::read(&target).expect("target"), b"untouched");
    assert_eq!(fs::read(&destination).expect("cli"), b"old cli");
}

#[test]
fn update_extraction_rejects_a_short_binary_inside_valid_gzip() {
    let tmp = tempfile::tempdir().unwrap();
    let raw = update_test_tar(&[("omg", b"full payload")]);
    let bytes = gzip_bytes(&raw[..512 + 4]);
    assert!(extract_update_binaries(&bytes, tmp.path(), "release.tar.gz").is_err());
}

#[test]
fn update_extraction_preserves_an_existing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("omg");
    fs::write(&path, b"original").unwrap();
    let bytes = update_test_archive(&[("omg", b"replacement")]);
    assert!(extract_update_binaries(&bytes, tmp.path(), "release.tar.gz").is_err());
    assert_eq!(fs::read(path).unwrap(), b"original");
}

#[test]
fn update_extraction_finds_wrapped_ci_layout() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let bytes = update_test_archive(&[("omg-v1.2.3-x86_64-linux-arch/omg", b"#!/bin/sh\n")]);
    let found = extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz")
        .expect("extraction must succeed");
    let expected = tmp.path().join("omg-v1.2.3-x86_64-linux-arch/omg");
    assert_eq!(found, (Some(expected.clone()), None));
    assert_eq!(std::fs::read(&expected).expect("binary"), b"#!/bin/sh\n");
}

#[test]
fn update_extraction_finds_flat_layout_fallback() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let bytes = update_test_archive(&[("omg", b"#!/bin/sh\n")]);
    let found = extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz")
        .expect("extraction must succeed");
    let expected = tmp.path().join("omg");
    assert_eq!(found, (Some(expected.clone()), None));
    assert_eq!(std::fs::read(&expected).expect("binary"), b"#!/bin/sh\n");
}

#[test]
fn update_extraction_returns_none_when_archive_has_no_binary() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let bytes = update_test_archive(&[("omg-v1.2.3-x86_64-linux-arch/README", b"docs")]);
    assert_eq!(
        extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz",)
            .expect("extraction must succeed"),
        (None, None)
    );
}

#[test]
fn update_extraction_refuses_traversal_entry() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut raw = update_test_tar(&[("omg-v1.2.3-x86_64-linux-arch/omg", b"pwned")]);
    retarget_first_entry(&mut raw, b"omg-v1.2.3-x86_64-linux-arch/../../evil");
    let bytes = gzip_bytes(&raw);
    extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz")
        .expect_err("traversal entry must fail closed");
    assert!(!tmp.path().join("evil").exists());
}

#[test]
fn update_extraction_refuses_symlink_binary() {
    let raw = {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        builder
            .append_link(
                &mut header,
                "omg-v1.2.3-x86_64-linux-arch/omg",
                "/etc/hostname",
            )
            .expect("append symlink");
        builder.into_inner().expect("finish tar")
    };
    let bytes = gzip_bytes(&raw);
    let tmp = tempfile::tempdir().expect("temp dir");
    extract_update_binaries(&bytes, tmp.path(), "omg-v1.2.3-x86_64-linux-arch.tar.gz")
        .expect_err("symlink binary must fail closed");
}

/// A PATH-hijacked `gh` must never approve an update.
#[cfg(unix)]
#[test]
fn attestation_ignores_path_hijacked_gh() {
    use std::os::unix::fs::PermissionsExt;

    const NAME: &str = "cli::self_update::tests::attestation_ignores_path_hijacked_gh";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    let fixture = tempfile::tempdir_in("/var/tmp").expect("private fixture");
    let impostor = fixture.path().join("gh");
    let marker = fixture.path().join("impostor-executed");
    fs::write(
        &impostor,
        "#!/bin/sh\nprintf executed > \"$OMG_ATTESTATION_TEST_MARKER\"\n",
    )
    .expect("impostor script");
    fs::set_permissions(&impostor, fs::Permissions::from_mode(0o755))
        .expect("impostor permissions");
    let status = std::process::Command::new(&impostor)
        .env("OMG_ATTESTATION_TEST_MARKER", &marker)
        .status()
        .expect("run marker control");
    assert!(status.success());
    assert_eq!(fs::read(&marker).expect("marker control"), b"executed");
    fs::remove_file(&marker).expect("reset marker");

    let archive = fixture.path().join("archive.tar.gz");
    fs::write(&archive, b"unverified archive").expect("archive fixture");
    let absent = fixture.path().join("no-trusted-gh");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("attestation test runtime");
    temp_env::with_vars(
        [
            ("PATH", Some(fixture.path().to_str().expect("fixture path"))),
            (
                "OMG_ATTESTATION_TEST_MARKER",
                Some(marker.to_str().expect("marker path")),
            ),
        ],
        || {
            let verified = runtime
                .block_on(verify_attestation_with_candidates(
                    &archive,
                    "v0.0.0-test",
                    &[absent.to_str().expect("candidate path")],
                    ATTESTATION_TIMEOUT,
                ))
                .expect("impostor must not error");
            assert!(!verified, "PATH impostor must not approve the archive");
            assert!(!marker.exists(), "PATH impostor must never run");

            let verified = runtime
                .block_on(verify_attestation_with_candidates(
                    &archive,
                    "v0.0.0-test",
                    &[impostor.to_str().expect("trusted candidate path")],
                    ATTESTATION_TIMEOUT,
                ))
                .expect("trusted fixture must execute");
            assert!(verified, "explicit trusted fixture must be accepted");
            assert_eq!(fs::read(&marker).expect("trusted marker"), b"executed");

            fs::write(&impostor, "#!/bin/sh\nexit 1\n").expect("rejecting verifier fixture");
            let error = runtime
                .block_on(verify_attestation_with_candidates(
                    &archive,
                    "v0.0.0-test",
                    &[impostor.to_str().expect("trusted candidate path")],
                    ATTESTATION_TIMEOUT,
                ))
                .expect_err("a negative verification must refuse the archive");
            assert!(
                error
                    .to_string()
                    .contains("Sigstore attestation verification FAILED")
            );

            fs::write(
                &impostor,
                format!(
                    "#!{}\n",
                    fixture.path().join("missing-interpreter").display()
                ),
            )
            .expect("broken executable fixture");
            let error = runtime
                .block_on(verify_attestation_with_candidates(
                    &archive,
                    "v0.0.0-test",
                    &[impostor.to_str().expect("trusted candidate path")],
                    ATTESTATION_TIMEOUT,
                ))
                .expect_err("a selected verifier that fails to launch must fail closed");
            assert!(error.to_string().contains("Failed to execute GitHub CLI"));
        },
    );
}

#[cfg(unix)]
#[tokio::test]
async fn attestation_timeout_reaps_the_verifier() -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    let fixture = tempfile::tempdir_in("/var/tmp")?;
    let verifier = fixture.path().join("gh");
    let archive = fixture.path().join("archive.tar.gz");
    fs::write(&archive, b"private archive fixture")?;
    let verifier_script = "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"$3.pid\"\nexec /bin/sleep 2\n";
    fs::write(&verifier, verifier_script)?;
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755))?;

    let error = verify_attestation_with_candidates(
        &archive,
        "v0.1.227",
        &[verifier.to_str().context("verifier path is not UTF-8")?],
        Duration::from_millis(500),
    )
    .await
    .expect_err("a verifier that exceeds its deadline must fail closed");
    assert!(format!("{error:#}").contains("attestation check timed out"));
    let pid = fs::read_to_string(archive.with_extension("gz.pid"))?
        .trim()
        .parse()?;
    assert_eq!(kill(Pid::from_raw(pid), None), Err(Errno::ESRCH));
    Ok(())
}

#[test]
fn unverified_provenance_refuses_by_default() {
    // SEC-R1-02: without `gh` and without the opt-in, self-update must
    // refuse rather than downgrade to a warning.
    let err = decide_unverified_provenance(false)
        .expect_err("unverified provenance must refuse by default");
    let message = format!("{err:#}");
    assert!(
        message.contains("Refusing to install"),
        "refusal must state it is refusing, got: {message}"
    );
    assert!(
        message.contains("gh attestation verify"),
        "refusal must explain manual verification, got: {message}"
    );
    assert!(
        message.contains(ALLOW_UNVERIFIED_PROVENANCE_ENV),
        "refusal must name the explicit opt-in, got: {message}"
    );
}

#[test]
fn unverified_provenance_proceeds_only_with_explicit_opt_in() {
    decide_unverified_provenance(true)
        .expect("explicit opt-in must be the only path past the gate");
}

#[test]
fn allow_unverified_opt_in_requires_explicit_truthy_value() {
    for value in [
        None,
        Some(""),
        Some("0"),
        Some("false"),
        Some("no"),
        Some("yes "),
        Some("TRUE"),
        Some("on"),
    ] {
        assert!(
            !parse_allow_unverified(value),
            "value {value:?} must not open the escape hatch"
        );
    }
    for value in [Some("1"), Some("true"), Some("yes")] {
        assert!(
            parse_allow_unverified(value),
            "value {value:?} must be an explicit opt-in"
        );
    }
}

async fn with_release_fixture<T>(
    path: &str,
    status: &str,
    body: &[u8],
    fetch: impl AsyncFnOnce(&str) -> Result<T>,
) -> Result<T> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}{path}", listener.local_addr()?);
    let serve = async {
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut request_line = String::new();
        stream.read_line(&mut request_line).await?;
        anyhow::ensure!(request_line == format!("GET {path} HTTP/1.1\r\n"));
        let mut stream = stream.into_inner();
        stream
            .write_all(&http_response(status, body.len(), body))
            .await?;
        Result::<()>::Ok(())
    };
    let (value, served) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(fetch(&url), serve)
    })
    .await?;
    served?;
    value
}

async fn fetch_fixture_marker(status: &str, body: &[u8]) -> Result<Version> {
    with_release_fixture("/latest-version", status, body, async |url| {
        let client = reqwest::Client::builder().no_proxy().build()?;
        fetch_latest_version_from(&client, url).await
    })
    .await
}

#[tokio::test]
async fn fetch_checksum_reads_the_release_sidecar_over_http() -> Result<()> {
    let digest = "a".repeat(64);
    let body = format!("{digest}  omg.tar.gz\n");
    let actual = with_release_fixture(
        "/omg.tar.gz.sha256",
        "200 OK",
        body.as_bytes(),
        fetch_checksum,
    )
    .await?;
    assert_eq!(actual, digest);
    Ok(())
}

#[tokio::test]
async fn latest_version_reads_the_release_marker_over_http() -> Result<()> {
    let version = fetch_fixture_marker("200 OK", b"  1.2.3\n").await?;
    assert_eq!(version, Version::new(1, 2, 3));
    Ok(())
}

#[tokio::test]
async fn latest_version_rejects_an_oversized_http_body() {
    let body = vec![b' '; MAX_LATEST_VERSION_BYTES + 1];
    let error = fetch_fixture_marker("200 OK", &body)
        .await
        .expect_err("oversized release marker must fail");
    assert!(error.to_string().contains("exceeded the 256 byte bound"));
}

#[tokio::test]
async fn latest_version_rejects_an_unsuccessful_http_status() {
    let error = fetch_fixture_marker("503 Service Unavailable", b"1.2.3")
        .await
        .expect_err("release marker from a failed HTTP request must be rejected");
    assert!(error.to_string().contains("Request failed: 503"));
}
