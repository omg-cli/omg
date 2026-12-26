use super::*;
use crate::runtimes::common::mark_test_runtime_complete;
use std::collections::HashMap;
use std::fs;
use tempfile::tempdir;

fn read_pin_file(path: &Path) -> Result<Option<String>> {
    read_pin_file_checked(path, false, crate::config::mise_config::current_euid())
}

/// Resolution fixtures establish explicit authority before exercising PATH
/// formatting. The unreviewed-selection regression calls the production
/// function directly and does not use this fixture owner.
fn build_path_additions<S: std::hash::BuildHasher>(
    versions: &HashMap<String, String, S>,
) -> Result<Vec<String>> {
    for (runtime, bin) in super::selected_runtime_paths(versions)? {
        let root = match runtime.as_str() {
            "bun" | "dotnet" => bin.clone(),
            "swift" => bin
                .parent()
                .and_then(Path::parent)
                .context("Missing Swift fixture root")?
                .to_path_buf(),
            _ => bin
                .parent()
                .context("Missing runtime fixture root")?
                .to_path_buf(),
        };
        let version = root
            .file_name()
            .and_then(|name| name.to_str())
            .context("Missing runtime fixture version")?;
        crate::runtimes::security::fixture_prepare(&runtime, version, &root, &root)?;
    }
    super::build_path_additions(versions)
}

fn emitted_hook_output(shell: &str, name: &str) -> Option<String> {
    const CHILD: &str = "OMG_PRINTED_HOOK_TEST";
    const SHELL: &str = "OMG_PRINTED_HOOK_SHELL";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        let requested = std::env::var(SHELL).expect("requested fixture shell");
        println!("PRINTED_HOOK_BEGIN {name} {requested}");
        print_hook(&requested).expect("print requested hook");
        println!("PRINTED_HOOK_END {name} {requested}");
        return None;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name,
            "--nocapture",
            "--color",
            "never",
            "--test-threads=1",
        ])
        .env(CHILD, name)
        .env(SHELL, shell)
        .output()
        .expect("capture printed hook fixture");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 hook output");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.len() + stderr.len() <= 128 * 1024,
        "hook fixture exceeded capture limit:\n{stdout}\n{stderr}"
    );
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "hook fixture {name}/{shell} failed ({}):\n{stdout}\n{stderr}",
        output.status
    );
    let begin = format!("PRINTED_HOOK_BEGIN {name} {shell}\n");
    let end = format!("PRINTED_HOOK_END {name} {shell}\n");
    assert_eq!(stdout.matches(&begin).count(), 1, "{stdout}");
    assert_eq!(stdout.matches(&end).count(), 1, "{stdout}");
    let (_, printed) = stdout.split_once(&begin).expect("hook begin frame");
    let (printed, _) = printed.split_once(&end).expect("hook end frame");
    Some(printed.to_string())
}

#[cfg(unix)]
#[tokio::test]
async fn fish_hook_roundtrips_backslashes_and_apostrophes_in_runtime_paths() -> Result<()> {
    use tokio::io::AsyncReadExt as _;
    const NAME: &str =
        "hooks::tests::fish_hook_roundtrips_backslashes_and_apostrophes_in_runtime_paths";
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(NAME) {
        println!("FISH_RUNTIME_PATH_ALL_THREE_CASES_COMPLETED");
        return Ok(());
    }
    anyhow::ensure!(!crate::core::is_root(), "fixture must run as ordinary user");
    let directory = tempdir()?;
    let project = directory.path().join("project");
    fs::create_dir(&project)?;
    fs::write(project.join(".python-version"), "3.12.0\n")?;
    fs::write(project.join("package.json"), "{")?;
    assert!(detect_versions(&project).is_err());
    for dirname in ["normal", r"backslash\\pair", r"backslash\'apostrophe"] {
        let data = directory.path().join(dirname);
        let selected = data.join("versions/python/3.12.0/bin");
        fs::create_dir_all(&selected)?;
        let version_root = selected.parent().context("Python fixture version root")?;
        let config = directory.path().join("config");
        let emitted = temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ],
            || {
                crate::runtimes::security::fixture_prepare(
                    "python",
                    "3.12.0",
                    version_root,
                    version_root,
                )
                .expect("prepare reviewed Python path fixture");
                hook_env_output(HookShell::Fish, &project)
            },
        )
        .expect("render the reviewed Python Fish hook");
        anyhow::ensure!(
            emitted.contains("_OMG_PATH_ADDITIONS"),
            "fixture must emit a path"
        );
        let script =
            format!("{emitted}\nprintf '%s\\n' \"$PATH[1]\" \"$_OMG_PATH_ADDITIONS[1]\"\n");
        let mut child = tokio::process::Command::new("fish")
            .args(["--no-config", "-c", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("real Fish is mandatory for the path round-trip fixture")?;
        let stdout = child.stdout.take().context("Fish stdout")?;
        let stderr = child.stderr.take().context("Fish stderr")?;
        let captured = async {
            let (status, stdout, stderr) = tokio::try_join!(
                child.wait(),
                async {
                    let mut bytes = Vec::new();
                    stdout.take(16 * 1024).read_to_end(&mut bytes).await?;
                    Ok::<_, std::io::Error>(bytes)
                },
                async {
                    let mut bytes = Vec::new();
                    stderr.take(16 * 1024).read_to_end(&mut bytes).await?;
                    Ok::<_, std::io::Error>(bytes)
                },
            )?;
            Ok::<_, std::io::Error>((status, stdout, stderr))
        };
        let (status, stdout, stderr) =
            match tokio::time::timeout(std::time::Duration::from_secs(2), captured).await {
                Ok(Ok(output)) => output,
                failure => {
                    if child.try_wait()?.is_none() {
                        child.kill().await?;
                    }
                    child.wait().await?;
                    anyhow::bail!("Fish child failed; killed and reaped: {failure:?}");
                }
            };
        anyhow::ensure!(
            status.success(),
            "Fish failed: {}",
            String::from_utf8_lossy(&stderr)
        );
        let expected = format!("{0}\n{0}\n", selected.display());
        anyhow::ensure!(
            stdout == expected.as_bytes(),
            "Fish changed runtime path {dirname:?}; expected{expected:?}, got{:?}",
            String::from_utf8_lossy(&stdout)
        );
        println!("FISH_RUNTIME_PATH_ROUNDTRIP_PASS {dirname:?}");
    }
    directory.close()?;
    Ok(())
}

#[test]
fn managed_paths_require_readiness_and_support_swift_layout() {
    let dir = tempfile::tempdir().unwrap();
    let erlang = dir.path().join("versions/erlang/28.0/bin");
    std::fs::create_dir_all(&erlang).unwrap();
    mark_test_runtime_complete(erlang.parent().unwrap()).unwrap();
    assert_eq!(
        validated_runtime_bin_dir(dir.path(), "erlang", "28.0"),
        Some(erlang.clone())
    );
    std::fs::write(
        erlang
            .parent()
            .unwrap()
            .join(crate::runtimes::common::INSTALL_PENDING_MARKER),
        b"",
    )
    .unwrap();
    assert!(validated_runtime_bin_dir(dir.path(), "erlang", "28.0").is_none());
    let swift = dir.path().join("versions/swift/6.1.2/usr/bin");
    std::fs::create_dir_all(&swift).unwrap();
    mark_test_runtime_complete(swift.ancestors().nth(2).unwrap()).unwrap();
    assert_eq!(
        validated_runtime_bin_dir(dir.path(), "swift", "6.1.2"),
        Some(swift)
    );
}

#[test]
fn automatic_hooks_ignore_all_project_environment() {
    let root = tempdir().unwrap();
    let child = root.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::write(
        root.path().join("mise.toml"),
        r#"
[env]
PROMPT_COMMAND = "touch hook-executed"
PS1 = "$(touch hook-executed)"
PATH = "/hostile"
BASH_ENV = "/hostile/script"
SHELL = false
[env._]
file = "missing.env"
source = "missing.sh"
path = "hostile"
"#,
    )
    .unwrap();
    for shell in [HookShell::Bash, HookShell::Zsh, HookShell::Fish] {
        assert!(hook_env_output(shell, &child).unwrap().is_empty());
    }
    let output = hook_env_output(HookShell::Bash, &child).unwrap();
    let script = format!("{output}\nprintf '%s' preserved");
    let result = std::process::Command::new("bash")
        .args(["--noprofile", "--norc", "-c", &script])
        .current_dir(&child)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"preserved");
    assert!(!child.join("hook-executed").exists());
    fs::write(
        root.path().join("hostile.env"),
        "PROMPT_COMMAND=touch hook-executed\nPS1=$(touch hook-executed)\nPATH=/hostile\n",
    )
    .unwrap();
    fs::write(
        root.path().join("mise.toml"),
        "[env._]\nfile = 'hostile.env'\n",
    )
    .unwrap();
    for shell in [HookShell::Bash, HookShell::Zsh, HookShell::Fish] {
        assert!(hook_env_output(shell, &child).unwrap().is_empty());
    }
}

/// Shell integration removal deletes exactly the lines OMG owns,
/// backs the rc file up first, and is a no-op the second time.
/// Serial: HOME is process-global environment.
#[serial_test::serial]
#[test]
fn hook_uninstall_removes_only_owned_lines() {
    let home = tempdir().unwrap();
    let home_str = home.path().to_string_lossy().into_owned();
    let vars: Vec<(&str, Option<&str>)> = vec![("HOME", Some(home_str.as_str()))];
    temp_env::with_vars(&vars, || {
        let rc = home.path().join(".bashrc");
        fs::write(
            &rc,
            "alias ll=\"ls -l\"\n# OMG Package Manager\neval \"$(omg hook bash)\"\n",
        )
        .unwrap();
        assert!(remove_hook("bash").unwrap());
        let kept = fs::read_to_string(&rc).unwrap();
        assert!(kept.contains("alias ll"), "{kept}");
        assert!(!kept.contains("omg hook"), "{kept}");
        assert!(!kept.contains("OMG Package Manager"), "{kept}");
        assert!(home.path().join(".bashrc.omg-backup").exists());
        assert!(!remove_hook("bash").unwrap());
    });
}

#[cfg(unix)]
#[serial_test::serial]
#[test]
fn hook_uninstall_preserves_symlink_managed_rc_files() {
    use std::os::unix::fs::symlink;

    let home = tempdir().unwrap();
    temp_env::with_var("HOME", Some(home.path()), || {
        for (shell, relative) in [
            ("bash", ".bashrc"),
            ("zsh", ".zshrc"),
            ("fish", ".config/fish/config.fish"),
        ] {
            let target = home.path().join(format!("managed-{shell}"));
            let content = format!(
                "# OMG Package Manager\n{}\n",
                hook_line(shell.parse().unwrap())
            );
            fs::write(&target, &content).unwrap();
            let rc = home.path().join(relative);
            fs::create_dir_all(rc.parent().unwrap()).unwrap();
            symlink(&target, &rc).unwrap();

            let error = remove_hook(shell).expect_err("refuse to replace a managed symlink");
            assert!(error.to_string().contains("symlink"));
            assert_eq!(fs::read_link(&rc).unwrap(), target);
            assert_eq!(fs::read_to_string(&target).unwrap(), content);

            fs::remove_file(&target).unwrap();
            assert!(
                remove_hook(shell).is_err(),
                "dangling links are not absent rc files"
            );
            assert!(fs::symlink_metadata(&rc).unwrap().file_type().is_symlink());
        }
    });
}

#[serial_test::serial]
#[test]
fn hook_uninstall_distinguishes_missing_and_non_regular_rc_files() {
    let home = tempdir().unwrap();
    temp_env::with_var("HOME", Some(home.path()), || {
        assert!(!remove_hook("bash").unwrap());
        fs::create_dir(home.path().join(".bashrc")).unwrap();
        assert!(
            remove_hook("bash").is_err(),
            "a directory must not be reported as an absent hook"
        );
    });
}

#[test]
fn hostile_python_pin_never_reaches_path() {
    let data = tempdir().unwrap();
    // The directory a hostile `../..` pin would resolve to really exists,
    // so only the validator (not the existence check) can reject it.
    fs::create_dir_all(data.path().join("bin")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("python".to_string(), "../..".to_string())]);
        let additions = build_path_additions(&versions).unwrap();
        assert!(
            additions.is_empty(),
            "traversal pin must be rejected, got {additions:?}"
        );
    });
}

#[test]
fn all_pinned_runtimes_reject_traversal_versions() {
    let data = tempdir().unwrap();
    fs::create_dir_all(data.path().join("bin")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        for runtime in ["python", "go", "ruby", "java"] {
            let versions = HashMap::from([(runtime.to_string(), "../..".to_string())]);
            let additions = build_path_additions(&versions).unwrap();
            assert!(
                additions.is_empty(),
                "{runtime}: traversal pin must be rejected, got {additions:?}"
            );
        }
    });
}

#[test]
fn valid_python_pin_resolves_to_existing_bin_dir() {
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system directories
        // regardless of OMG_DATA_DIR, so this fixture test only applies
        // to unprivileged runs.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let data = tempdir().unwrap();
    fs::create_dir_all(data.path().join("versions/python/3.12.0/bin")).unwrap();
    mark_test_runtime_complete(&data.path().join("versions/python/3.12.0")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("python".to_string(), "3.12.0".to_string())]);
        let additions = build_path_additions(&versions).unwrap();
        assert_eq!(
            additions.len(),
            1,
            "valid pin should resolve: {additions:?}"
        );
        assert!(additions[0].ends_with("bin"));
    });
}

#[test]
fn automatic_selection_does_not_emit_an_unreviewed_runtime_path() {
    const NAME: &str = "hooks::tests::automatic_selection_does_not_emit_an_unreviewed_runtime_path";
    if crate::config::Settings::rerun_test_unprivileged(NAME)
        || crate::core::testing::run_isolated_test(NAME)
    {
        return;
    }
    let data = tempdir().unwrap();
    let bin = data.path().join("versions/python/3.12.0/bin");
    fs::create_dir_all(&bin).unwrap();
    mark_test_runtime_complete(bin.parent().unwrap()).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        assert!(crate::runtimes::common::is_trusted_runtime_bin_dir(&bin));
        let versions = HashMap::from([("python".to_string(), "3.12.0".to_string())]);
        let paths = super::build_path_additions(&versions)
            .expect("an unreviewed exact pin must refuse softly in the automatic hook");
        assert!(
            paths.is_empty(),
            "unreviewed runtime reached PATH: {paths:?}"
        );
    });
}

#[test]
fn python_version_file_wins_over_same_directory_pyproject() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".python-version"), "3.11.9").unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[project]\nname = \"x\"\nrequires-python = \">=3.12\"\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();

    assert_eq!(
        versions.get("python"),
        Some(&"3.11.9".to_string()),
        "same-directory .python-version must win over pyproject.toml"
    );
}

#[test]
fn pyproject_requires_python_is_detected_with_raw_specifier() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[project]\nname = \"x\"\nrequires-python = \"  >=3.12  \"\n\n[tool.poetry]\nname = \"y\"\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();

    assert_eq!(
        versions.get("python"),
        Some(&">=3.12".to_string()),
        "requires-python specifier must be trimmed and preserved raw"
    );
}

#[test]
fn pyproject_requires_python_resolves_to_newest_installed_match() {
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system directories
        // regardless of OMG_DATA_DIR, so this fixture test only applies
        // to unprivileged runs.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[project]\nrequires-python = \">=3.12\"\n",
    )
    .unwrap();
    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("python"), Some(&">=3.12".to_string()));

    let data = tempdir().unwrap();
    for version in ["3.12.4", "3.13.1"] {
        fs::create_dir_all(
            data.path()
                .join("versions/python")
                .join(version)
                .join("bin"),
        )
        .unwrap();
        mark_test_runtime_complete(&data.path().join("versions/python").join(version)).unwrap();
    }
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let additions = build_path_additions(&versions).unwrap();
        assert_eq!(
            additions.len(),
            1,
            "raw specifier must resolve through the generic resolver: {additions:?}"
        );
        assert!(
            additions[0].ends_with("versions/python/3.13.1/bin"),
            "newest installed match must win: {additions:?}"
        );
    });
}

#[test]
fn pyproject_without_project_section_pins_nothing() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[tool.poetry]\nname = \"x\"\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();

    assert!(
        !versions.contains_key("python"),
        "poetry-only pyproject must not pin python, got {versions:?}"
    );
}

#[test]
fn malformed_pyproject_fails_closed() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("pyproject.toml"), "project = [").unwrap();

    let error =
        detect_versions(dir.path()).expect_err("malformed pyproject.toml must not be ignored");
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn deno_pin_files_are_detected() {
    for (filename, version) in [(".deno-version", "2.1.4"), (".dvmrc", "2.0.0")] {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(filename), version).unwrap();

        let versions = detect_versions(dir.path()).unwrap();

        assert_eq!(
            versions.get("deno"),
            Some(&version.to_string()),
            "{filename} must pin deno"
        );
    }
}

#[test]
fn deno_version_file_wins_over_dvmrc() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".deno-version"), "2.1.4").unwrap();
    fs::write(dir.path().join(".dvmrc"), "2.0.0").unwrap();

    let versions = detect_versions(dir.path()).unwrap();

    assert_eq!(
        versions.get("deno"),
        Some(&"2.1.4".to_string()),
        ".deno-version must win over .dvmrc"
    );
}

#[test]
fn deno_two_component_request_selects_newest_installed_patch() {
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system directories
        // regardless of OMG_DATA_DIR, so this fixture test only applies
        // to unprivileged runs.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let data = tempdir().unwrap();
    for version in ["1.40.1", "1.40.9", "1.41.0"] {
        fs::create_dir_all(data.path().join("versions/deno").join(version).join("bin")).unwrap();
        mark_test_runtime_complete(&data.path().join("versions/deno").join(version)).unwrap();
    }
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("deno".to_string(), "1.40".to_string())]);
        let additions = build_path_additions(&versions).unwrap();
        assert_eq!(
            additions,
            vec![
                data.path()
                    .join("versions/deno/1.40.9/bin")
                    .display()
                    .to_string()
            ],
            "a two-component request is compatible (~1.40.0) and must pick the newest 1.40.x"
        );
    });
}

#[test]
fn uninstall_preserves_unrelated_legacy_headers() {
    let keep = "# OMG Package Manager\r\nalias packages=omg\r\n# OMG Package Manager\r\neval \"$(omg hook zsh)\"\r\n";
    let input = format!("{keep}# OMG Package Manager\r\neval \"$(omg hook bash)\"");
    assert_eq!(without_hook(&input, HookShell::Bash), keep);
    assert_eq!(without_hook(keep, HookShell::Bash), keep);
}

#[test]
fn uninstall_removes_init_block_and_preserves_manual_daemon_command() {
    let manual = "omg daemon >/dev/null 2>&1 &\r\n";
    let config = format!(
        "{manual}# OMG shell integration\n# Start OMG daemon if not running (for 22x faster searches)\nomg daemon >/dev/null 2>&1 &\neval \"$(omg hook bash)\"\nalias ll=ls"
    );
    assert_eq!(
        without_hook(&config, HookShell::Bash),
        format!("{manual}alias ll=ls")
    );
    assert_eq!(
        without_hook(
            "# OMG shell integration\nomg hook fish | source\n",
            HookShell::Fish
        ),
        ""
    );
}

#[test]
fn version_request_semantics_match_compat_rules() {
    let render = |request: &str| normalize_version_req(request).map(|req| req.to_string());
    assert_eq!(render("v1.2.3-rc.1").as_deref(), Some("=1.2.3-rc.1"));
    assert_eq!(
        render("3.12").as_deref(),
        Some("~3.12.0"),
        "bare two-component request must become compatible"
    );
    assert_eq!(
        render("3.12.0").as_deref(),
        Some("=3.12.0"),
        "full three-component request must stay exact"
    );
    assert_eq!(
        render("3").as_deref(),
        Some("^3.0.0"),
        "major request must keep compatible-major semantics"
    );
}

#[test]
fn java_two_component_request_maps_to_feature_directory() {
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system directories
        // regardless of OMG_DATA_DIR, so this fixture test only applies
        // to unprivileged runs.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let data = tempdir().unwrap();
    fs::create_dir_all(data.path().join("versions/java/21/bin")).unwrap();
    mark_test_runtime_complete(&data.path().join("versions/java/21")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("java".to_string(), "21.0".to_string())]);
        let additions = build_path_additions(&versions).unwrap();
        assert_eq!(
            additions,
            vec![
                data.path()
                    .join("versions/java/21/bin")
                    .display()
                    .to_string()
            ],
            "java 21.0 must map to the feature-number directory 21"
        );
    });
}

#[test]
fn non_feature_java_request_fails_soft_in_hook_path_building() {
    let data = tempdir().unwrap();
    fs::create_dir_all(data.path().join("versions/java/21/bin")).unwrap();
    mark_test_runtime_complete(&data.path().join("versions/java/21")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        for request in ["21.0.5", "latest", "21-ea"] {
            let versions = HashMap::from([("java".to_string(), request.to_string())]);
            let additions = build_path_additions(&versions)
                .expect("non-feature java request must not fail the hook");
            assert!(
                additions.is_empty(),
                "non-feature request {request:?} must skip java, got {additions:?}"
            );
        }
    });
}

#[test]
fn vendor_companion_commands_share_the_selected_path() {
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system directories
        // regardless of OMG_DATA_DIR, so this fixture test only applies
        // to unprivileged runs.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let data = tempdir().unwrap();
    for (runtime, version, relative_bin, primary, companion) in [
        ("node", "20.10.0", "bin", "node", "npm"),
        ("python", "3.12.0", "bin", "python3", "pip"),
        ("bun", "1.2.0", "", "bun", "bunx"),
        ("deno", "2.9.6", "bin", "deno", "deno-lsp"),
        ("swift", "6.2.0", "usr/bin", "swift", "swiftc"),
    ] {
        let selected = if relative_bin.is_empty() {
            data.path().join("versions").join(runtime).join(version)
        } else {
            data.path()
                .join("versions")
                .join(runtime)
                .join(version)
                .join(relative_bin)
        };
        fs::create_dir_all(&selected).unwrap();
        mark_test_runtime_complete(&data.path().join("versions").join(runtime).join(version))
            .unwrap();
        fs::write(selected.join(primary), b"#!/bin/sh").unwrap();
        fs::write(selected.join(companion), b"#!/bin/sh").unwrap();

        temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
            let versions = HashMap::from([(runtime.to_string(), version.to_string())]);
            let additions = build_path_additions(&versions).unwrap();
            assert_eq!(additions, vec![selected.display().to_string()]);
            assert!(selected.join(primary).is_file());
            assert!(selected.join(companion).is_file());
        });
    }
}

#[test]
fn full_version_pin_does_not_select_a_newer_patch() {
    if crate::core::is_root() {
        // Same elevated-path isolation as
        // deno_two_component_request_selects_newest_installed_patch.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let data = tempdir().unwrap();
    let exact = data.path().join("versions/python/3.12.0/bin");
    fs::create_dir_all(&exact).unwrap();
    fs::create_dir_all(data.path().join("versions/python/3.12.9/bin")).unwrap();
    mark_test_runtime_complete(exact.parent().unwrap()).unwrap();
    mark_test_runtime_complete(&data.path().join("versions/python/3.12.9")).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("python".to_string(), "3.12.0".to_string())]);
        assert_eq!(
            build_path_additions(&versions).unwrap(),
            vec![exact.display().to_string()]
        );
    });
}

#[test]
fn bash_hook_preserves_array_prompt_commands() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("bash")
        .args(["--noprofile", "--norc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("launch bash");
    let bash_hook = render_hook(HookShell::Bash, "/tmp/omg.status");
    let script =
        format!("PROMPT_COMMAND=(\"first\" \"second\")\n{bash_hook}\ndeclare -p PROMPT_COMMAND\n");
    child
        .stdin
        .as_mut()
        .expect("bash stdin")
        .write_all(script.as_bytes())
        .expect("write bash fixture");
    let output = child.wait_with_output().expect("wait for bash");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 bash output");
    assert!(stdout.contains("declare -a PROMPT_COMMAND="), "{stdout}");
    assert!(stdout.contains("[0]=\"_omg_hook\""), "{stdout}");
    assert!(stdout.contains("[1]=\"first\""), "{stdout}");
    assert!(stdout.contains("[2]=\"second\""), "{stdout}");
}

#[test]
fn posix_quoting_neutralizes_metacharacters() {
    assert_eq!(posix_single_quoted("/opt/bin"), "'/opt/bin'");
    assert_eq!(posix_single_quoted("a'b"), "'a'\\''b'");
    let hostile = "$(rm -rf ~)";
    // Inside single quotes nothing expands, so metacharacters are inert
    // verbatim; only embedded single quotes need escaping.
    assert_eq!(posix_single_quoted(hostile), "'$(rm -rf ~)'");
}

#[test]
fn fish_quoting_escapes_embedded_quotes() {
    assert_eq!(fish_single_quoted("/opt/bin"), "'/opt/bin'");
    assert_eq!(fish_single_quoted("a'b"), "'a\\'b'");
}

#[test]
fn rust_toolchain_toml_uses_structured_channel_parsing() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("rust-toolchain.toml"),
        "# channel = \"nightly\"\n[toolchain]\nchannel = \"stable\" # rolling\ncomponents = [\"rustfmt\"]\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();

    assert_eq!(versions.get("rust").map(String::as_str), Some("stable"));
}

#[test]
fn malformed_rust_toolchain_toml_fails_closed() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("rust-toolchain.toml"),
        "[toolchain]\nchannel = [\"nightly\"]\n",
    )
    .unwrap();

    let error = detect_versions(dir.path())
        .expect_err("malformed project-local toolchain must not be ignored");
    assert!(error.to_string().contains("Failed to parse"));
}

#[test]
fn test_detect_nvmrc() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".nvmrc"), "20.10.0").unwrap();

    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("node"), Some(&"20.10.0".to_string()));
}

#[test]
fn tool_named_multi_does_not_hide_package_engines() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".tool-versions"), "multi 1.0.0\n").unwrap();
    fs::write(
        dir.path().join("package.json"),
        r#"{"engines":{"node":"22"}}"#,
    )
    .unwrap();
    let pins = detect_versions(dir.path()).unwrap();
    assert_eq!(pins.get("node").map(String::as_str), Some("22"));
}

#[test]
fn test_detect_tool_versions() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".tool-versions"),
        "node 20.10.0\npython 3.12.0\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("node"), Some(&"20.10.0".to_string()));
    assert_eq!(versions.get("python"), Some(&"3.12.0".to_string()));
}

#[test]
fn test_node_version_priority() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".nvmrc"), "18.19.0").unwrap();
    fs::write(dir.path().join(".node-version"), "20.11.1").unwrap();

    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("node"), Some(&"20.11.1".to_string()));
}

#[test]
fn test_package_json_engines_and_volta() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("package.json"),
        r#"{
  "engines": { "node": ">=18 <21", "bun": "1.1.0" },
  "volta": { "node": "20.12.0" }
}"#,
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("node"), Some(&">=18 <21".to_string()));
    assert_eq!(versions.get("bun"), Some(&"1.1.0".to_string()));
}

#[test]
fn runtime_path_builders_reject_parent_directory_versions() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("versions/bin")).unwrap();

    assert!(validated_runtime_bin_dir(dir.path(), "node", "..").is_none());
    assert!(validated_runtime_bin_dir(dir.path(), "bun", "..").is_none());
}

#[test]
fn node_requirements_resolve_to_safe_installed_versions() {
    let dir = tempdir().unwrap();
    let expected = dir.path().join("versions/node/20.11.1/bin");
    fs::create_dir_all(&expected).unwrap();
    mark_test_runtime_complete(expected.parent().unwrap()).unwrap();

    assert_eq!(
        resolve_node_bin_path(dir.path(), "^20").unwrap(),
        Some(expected)
    );
}

#[test]
fn node_partial_request_skips_an_interrupted_exact_directory() {
    let dir = tempdir().unwrap();
    let installed = dir.path().join("versions/node/20.11.1");
    fs::create_dir_all(installed.join("bin")).unwrap();
    mark_test_runtime_complete(&installed).unwrap();
    fs::create_dir_all(dir.path().join("versions/node/20/bin")).unwrap();

    let resolved = resolve_node_bin_path(dir.path(), "20").unwrap();
    assert_eq!(resolved.unwrap(), installed.join("bin"));
}

#[test]
fn major_zero_selects_newest_matching_installed_directory() {
    let dir = tempdir().unwrap();
    for name in ["0.2.1", "v0.10.0", "1.0.0"] {
        let version = dir.path().join(name);
        fs::create_dir(&version).unwrap();
        mark_test_runtime_complete(&version).unwrap();
    }
    assert_eq!(
        resolve_installed_version_req(dir.path(), "0")
            .unwrap()
            .as_deref(),
        Some("v0.10.0")
    );
}

#[test]
fn semver_range_skips_completed_versions_without_a_semver_name() {
    let dir = tempdir().unwrap();
    let legacy = dir.path().join("20.11");
    fs::create_dir(&legacy).unwrap();
    mark_test_runtime_complete(&legacy).unwrap();

    assert!(
        resolve_installed_version_req(dir.path(), "^20")
            .unwrap()
            .is_none()
    );
}

#[test]
fn dotnet_exact_path_requires_a_completed_version() {
    let dir = tempdir().unwrap();
    let version = dir.path().join("versions/dotnet/9.0.100");
    fs::create_dir_all(&version).unwrap();
    assert!(validated_runtime_bin_dir(dir.path(), "dotnet", "9.0.100").is_none());

    mark_test_runtime_complete(&version).unwrap();
    assert_eq!(
        validated_runtime_bin_dir(dir.path(), "dotnet", "9.0.100"),
        Some(version)
    );
}

#[test]
fn resolve_installed_version_req_missing_dir_is_none() {
    let dir = tempdir().unwrap();
    assert!(
        resolve_installed_version_req(&dir.path().join("versions/node"), "^20")
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn resolve_installed_version_req_unreadable_dir_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "hooks::tests::resolve_installed_version_req_unreadable_dir_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let dir = tempdir().unwrap();
    let versions_dir = dir.path().join("versions/node");
    fs::create_dir_all(&versions_dir).unwrap();
    let original = fs::metadata(&versions_dir).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&versions_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_dir(&versions_dir).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=hooks::tests::resolve_installed_version_req_unreadable_dir_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = resolve_installed_version_req(&versions_dir, "^20");
    fs::set_permissions(&versions_dir, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable versions directory must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn test_tool_versions_non_native_runtimes() {
    // Test that .tool-versions detects runtimes we don't have native support for
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".tool-versions"),
        "deno 1.40.0\nelixir 1.16.0\nzig 0.11.0\n",
    )
    .unwrap();

    let versions = detect_versions(dir.path()).unwrap();
    assert_eq!(versions.get("deno"), Some(&"1.40.0".to_string()));
    assert_eq!(versions.get("elixir"), Some(&"1.16.0".to_string()));
    assert_eq!(versions.get("zig"), Some(&"0.11.0".to_string()));
}

#[test]
fn test_read_pin_file_missing_is_none() {
    let missing = tempdir().unwrap().path().join("does-not-exist");
    assert!(read_pin_file(&missing).unwrap().is_none());
}

#[test]
fn pin_reads_are_bounded() {
    let dir = tempdir().unwrap();
    let pin = dir.path().join(".nvmrc");
    fs::write(&pin, vec![b'1'; 1024 * 1024 + 1]).unwrap();
    assert!(read_pin_file(&pin).is_err());
    fs::write(&pin, "22.1.0\n").unwrap();
    assert_eq!(read_pin_file(&pin).unwrap().as_deref(), Some("22.1.0\n"));
}

#[cfg(unix)]
#[test]
fn dangling_pin_is_reported_without_discarding_other_shell_pins() -> Result<()> {
    let dir = tempdir()?;
    std::os::unix::fs::symlink("missing", dir.path().join(".node-version"))?;
    fs::write(dir.path().join(".nvmrc"), "22.1.0")?;
    let error = detect_versions(dir.path()).unwrap_err();
    assert!(error.to_string().contains(".node-version"));
    let pins = detect_versions_for_hook(dir.path());
    assert_eq!(pins.get("node").map(String::as_str), Some("22.1.0"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn pin_reads_reject_special_files() {
    let dir = tempdir().unwrap();
    let pin = dir.path().join(".nvmrc");
    std::os::unix::fs::symlink("/dev/zero", &pin).unwrap();
    assert!(read_pin_file(&pin).is_err());
    let fifo = dir.path().join("mise.toml");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(read_pin_file(&fifo).is_err()).unwrap());
    assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
}

#[cfg(unix)]
#[test]
fn test_detect_versions_unreadable_pin_errors() {
    if crate::config::Settings::rerun_test_unprivileged(
        "hooks::tests::test_detect_versions_unreadable_pin_errors",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let dir = tempdir().unwrap();
    let pin = dir.path().join(".nvmrc");
    fs::write(&pin, "20.10.0").unwrap();
    let original = fs::metadata(&pin).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&pin, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&pin).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=hooks::tests::test_detect_versions_unreadable_pin_errors uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = detect_versions(dir.path());
    fs::set_permissions(&pin, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable pin file must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn malformed_ancestor_pin_does_not_break_child_detection() {
    let root = tempdir().unwrap();
    let child = root.path().join("project");
    fs::create_dir(&child).unwrap();
    fs::write(root.path().join("package.json"), "not json").unwrap();
    fs::write(child.join(".nvmrc"), "20.10.0").unwrap();

    let versions = detect_versions(&child).expect("ancestor parse failure must be isolated");

    assert_eq!(versions.get("node"), Some(&"20.10.0".to_string()));
}

#[test]
fn fish_hook_uses_command_guard() {
    // A user function named `omg` must not shadow or recursively invoke the
    // hook's call into the real binary.
    assert!(
        FISH_HOOK.contains("command omg hook-env -s fish"),
        "fish hook must invoke the binary via `command omg`, got:\n{FISH_HOOK}"
    );

    let Some(output) = emitted_hook_output("fish", "hooks::tests::fish_hook_uses_command_guard")
    else {
        return;
    };
    assert!(output.contains("command omg hook-env -s fish"), "{output}");
}

#[test]
fn zsh_and_bash_hooks_keep_command_guard() {
    let zsh_hook = render_hook(HookShell::Zsh, "/tmp/omg.status");
    let bash_hook = render_hook(HookShell::Bash, "/tmp/omg.status");
    assert!(zsh_hook.contains("\\command omg hook-env -s zsh"));
    assert!(bash_hook.contains("\\command omg hook-env -s bash"));

    for shell in ["zsh", "bash"] {
        let Some(output) =
            emitted_hook_output(shell, "hooks::tests::zsh_and_bash_hooks_keep_command_guard")
        else {
            return;
        };
        assert!(
            output.contains(&format!("\\command omg hook-env -s {shell}")),
            "{output}"
        );
    }
}

#[test]
fn bash_hook_shares_fast_status_cache_and_layout_constants_with_zsh() {
    let zsh_hook = render_hook(HookShell::Zsh, "/tmp/omg.status");
    let bash_hook = render_hook(HookShell::Bash, "/tmp/omg.status");
    let header = crate::core::fast_status::FastStatus::new(0, 0, 0, 0);
    let magic_check = format!("-eq {}", header.magic);
    let ttl_check = format!(
        "<= {}",
        crate::core::fast_status::FAST_STATUS_FRESHNESS_SECS
    );
    for hook in [&zsh_hook, &bash_hook] {
        assert!(hook.contains("_omg_refresh_cache"));
        #[expect(clippy::literal_string_with_formatting_args)]
        {
            assert!(hook.contains("omg-ec() { echo ${_OMG_EXPLICIT:-0}; }"));
            assert!(hook.contains("omg-tc() { echo ${_OMG_TOTAL:-0}; }"));
            assert!(hook.contains("omg-oc() { echo ${_OMG_ORPHANS:-0}; }"));
            assert!(hook.contains("omg-uc() { echo ${_OMG_UPDATES:-0}; }"));
        }
        assert!(hook.contains(&magic_check));
        assert!(hook.contains(&ttl_check));
        assert!(!hook.contains("alias omg-ec="));
    }
}

#[test]
fn printed_hooks_use_only_the_generated_environment_restore() {
    const TEST: &str = "hooks::tests::printed_hooks_use_only_the_generated_environment_restore";
    for shell in ["bash", "zsh", "fish"] {
        let Some(output) = emitted_hook_output(shell, TEST) else {
            return;
        };
        assert!(output.contains(&format!("command omg hook-env -s {shell}")));
        assert!(
            !output.contains("_OMG_ENV_RESTORE"),
            "{shell} hook must not interpret a caller-provided restore variable"
        );
    }
}

#[test]
fn zsh_hook_registers_completions_on_load() {
    let zsh_hook = render_hook(HookShell::Zsh, "/tmp/omg.status");
    assert!(zsh_hook.contains("fpath=(\"$HOME/.oh-my-zsh/completions\" \"$HOME/.zfunc\" $fpath)"));
    assert!(zsh_hook.contains("autoload -Uz _omg"));
    assert!(zsh_hook.contains("compdef _omg omg"));
    let registration = zsh_hook
        .split("# ~/.zfunc is not on a default omz fpath")
        .nth(1)
        .expect("completion registration block");
    assert!(
        !registration.contains("local "),
        "top-level hook registration must not use local"
    );

    let Some(output) = emitted_hook_output(
        "zsh",
        "hooks::tests::zsh_hook_registers_completions_on_load",
    ) else {
        return;
    };
    assert!(
        output.contains("fpath=(\"$HOME/.oh-my-zsh/completions\" \"$HOME/.zfunc\" $fpath)"),
        "{output}"
    );
    assert!(output.contains("autoload -Uz _omg"), "{output}");
    assert!(output.contains("compdef _omg omg"), "{output}");
    let registration = output
        .split("# ~/.zfunc is not on a default omz fpath")
        .nth(1)
        .expect("emitted completion registration block");
    assert!(!registration.contains("local "), "{registration}");
}

#[test]
fn malformed_cwd_pin_degrades_to_empty_versions() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("package.json"), "not json").unwrap();
    // detect_versions still fails closed for the start directory...
    assert!(detect_versions(dir.path()).is_err());
    // ...but the hook path degrades gracefully.
    let versions = detect_versions_for_hook(dir.path());
    assert!(
        versions.is_empty(),
        "malformed cwd pin must yield no additions, got {versions:?}"
    );
}

#[test]
fn malformed_cwd_pin_hook_env_succeeds_with_no_path_output() -> Result<()> {
    let dir = tempdir()?;
    fs::write(dir.path().join("package.json"), "not json")?;
    for shell in [HookShell::Fish, HookShell::Bash, HookShell::Zsh] {
        assert_eq!(hook_env_output(shell, dir.path())?, "", "{shell:?}");
    }
    Ok(())
}

#[test]
fn shell_hook_keeps_dedicated_pins_when_a_mise_layer_is_invalid() -> Result<()> {
    let directory = tempdir()?;
    fs::write(directory.path().join(".go-version"), "1.26.0\n")?;
    fs::write(directory.path().join("mise.toml"), "[tools")?;
    assert!(detect_versions(directory.path()).is_err());
    let pins = detect_versions_for_hook(directory.path());
    assert_eq!(pins.get("go").map(String::as_str), Some("1.26.0"));
    Ok(())
}

#[test]
fn shell_hook_keeps_detected_pins_at_the_mise_file_limit() -> Result<()> {
    let directory = tempdir()?;
    let fragments = directory.path().join(".config/mise/conf.d");
    fs::create_dir_all(&fragments)?;
    for index in 0..crate::config::mise_config::MAX_CONFIG_FILES {
        fs::write(fragments.join(format!("{index}.toml")), "[tools]\n")?;
    }
    let project = directory.path().join("project");
    fs::create_dir(&project)?;
    fs::write(project.join("mise.toml"), "[tools]\n")?;
    fs::write(project.join(".go-version"), "1.26.0\n")?;

    let error =
        detect_versions(&project).expect_err("explicit queries enforce the global file limit");
    assert!(
        error
            .to_string()
            .contains("Too many mise configuration files")
    );
    let pins = detect_versions_for_hook(&project);
    assert_eq!(pins.get("go").map(String::as_str), Some("1.26.0"));
    Ok(())
}

#[test]
fn test_detect_versions_invalid_package_json_errors() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("package.json"), "not json").unwrap();
    let error = detect_versions(dir.path()).unwrap_err();
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn resolve_nvm_alias_missing_is_none() {
    let dir = tempdir().unwrap();
    assert!(resolve_nvm_alias(dir.path(), "lts").unwrap().is_none());
}

#[test]
fn resolve_nvm_alias_follows_named_chains() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("alias/lts")).unwrap();
    fs::write(dir.path().join("alias/default"), "lts/jod\n").unwrap();
    fs::write(dir.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    assert_eq!(
        resolve_nvm_alias(dir.path(), "default").unwrap().as_deref(),
        Some("v22.14.0")
    );
    dir.close().unwrap();
}

#[test]
fn resolve_nvm_alias_strips_comments_and_empty_lines() {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join("alias")).unwrap();
    fs::write(
        dir.path().join("alias/default"),
        "# selected runtime\n\n v22.14.0 # pinned LTS\n",
    )
    .unwrap();
    assert_eq!(
        resolve_nvm_alias(dir.path(), "default").unwrap().as_deref(),
        Some("v22.14.0")
    );
    dir.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_lts_directory_follows_default_alias() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("alias/lts")).unwrap();
    fs::write(dir.path().join("alias/lts/*"), "lts/jod\n").unwrap();
    fs::write(dir.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    assert_eq!(
        resolve_nvm_alias(dir.path(), "lts").unwrap().as_deref(),
        Some("v22.14.0")
    );
    dir.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_symlink_cannot_escape_alias_directory() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let alias_dir = dir.path().join("alias");
    fs::create_dir(&alias_dir).unwrap();
    let outside = dir.path().join("outside");
    fs::write(&outside, "20.11.1\n").unwrap();
    symlink(&outside, alias_dir.join("default")).unwrap();

    assert!(resolve_nvm_alias(dir.path(), "default").unwrap().is_none());
    assert!(
        resolve_nvm_alias(dir.path(), "../outside")
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_unreadable_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "hooks::tests::resolve_nvm_alias_unreadable_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let dir = tempdir().unwrap();
    let alias_dir = dir.path().join("alias");
    fs::create_dir(&alias_dir).unwrap();
    let alias = alias_dir.join("lts");
    fs::write(&alias, "20.11.1\n").unwrap();
    let original = fs::metadata(&alias).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&alias).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=hooks::tests::resolve_nvm_alias_unreadable_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = resolve_nvm_alias(dir.path(), "lts");
    fs::set_permissions(&alias, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable nvm alias must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}
#[cfg(test)]
mod nvm_path_traversal_tests {
    use super::*;

    #[test]
    fn hostile_nvm_pin_cannot_escape_versions_tree() {
        // A repo-supplied pin traversing out of the nvm versions tree must
        // never reach PATH.
        for hostile in [
            "../../evil/bin",
            "../../../usr/local/bin",
            "v8.0.0/../../../evil",
            "..",
        ] {
            let result = nvm_node_bin(hostile).expect("nvm probe must not error");
            assert!(result.is_none(), "hostile pin {hostile:?} must be refused");
        }
    }
}

#[test]
fn mise_toml_tools_parse_and_defer_to_dedicated_pins() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[tools]\nnode = \"20\"\nripgrep = { version = \"14\" }\n\"cargo:exa\" = \"0.10\"\nempty = \"\"\n",
    )
    .unwrap();
    fs::write(dir.path().join(".node-version"), "18").unwrap();
    let versions = detect_versions_with_env(dir.path(), &HashMap::new()).unwrap();
    // Dedicated pin files win over mise.toml.
    assert_eq!(versions.get("node").map(String::as_str), Some("18"));
    assert_eq!(versions.get("ripgrep").map(String::as_str), Some("14"));
    assert!(!versions.keys().any(|key| key.contains(':')));
    assert!(!versions.contains_key("empty"));

    // Missing [tools] table is a no-op, not an error.
    let bare = tempdir().unwrap();
    fs::write(bare.path().join("mise.toml"), "[env]\nFOO = \"1\"\n").unwrap();
    let empty = detect_versions_with_env(bare.path(), &HashMap::new()).unwrap();
    assert!(empty.is_empty());
}

#[test]
fn mise_layers_preserve_nearest_directory_and_dedicated_pin_priority() {
    let root = tempdir().unwrap();
    let child = root.path().join("project");
    fs::create_dir(&child).unwrap();
    fs::write(root.path().join(".python-version"), "3.12").unwrap();
    fs::write(root.path().join("mise.toml"), "[tools]\nnode='18'\n").unwrap();
    fs::write(
        child.join("mise.toml"),
        "[tools]\nnodejs='20'\npython3='3.13'\n",
    )
    .unwrap();
    fs::write(child.join("mise.local.toml"), "[tools]\nnode='22'\n").unwrap();

    let pins = detect_versions_with_env(&child, &HashMap::new()).unwrap();
    assert_eq!(pins.get("node").map(String::as_str), Some("22"));
    assert_eq!(pins.get("python").map(String::as_str), Some("3.13"));

    fs::write(child.join(".node-version"), "24").unwrap();
    let pins = detect_versions_with_env(&child, &HashMap::new()).unwrap();
    assert_eq!(pins.get("node").map(String::as_str), Some("24"));
}

#[test]
fn mise_selected_pins_do_not_import_environment_directives() {
    let root = tempdir().unwrap();
    fs::write(root.path().join("mise.local.toml"), "[tools]\nnode='20'\n").unwrap();
    fs::write(
        root.path().join("mise.test.toml"),
        "[tools]\nnodejs='22'\n[env._]\nfile='missing.env'\nsource='missing.sh'\npath='hostile'\n",
    )
    .unwrap();
    let selection = HashMap::from([("MISE_ENV".into(), "test".into())]);
    let pins = detect_versions_with_env(root.path(), &selection).unwrap();
    assert_eq!(pins, HashMap::from([("node".into(), "22".into())]));
}

#[test]
fn malformed_ancestor_mise_configuration_does_not_discard_child_pins() {
    let root = tempdir().unwrap();
    let child = root.path().join("project");
    fs::create_dir(&child).unwrap();
    fs::write(root.path().join("mise.toml"), "[tools\ninvalid").unwrap();
    fs::write(child.join("mise.local.toml"), "[tools]\nnode='22'\n").unwrap();
    let pins = detect_versions_with_env(&child, &HashMap::new()).unwrap();
    assert_eq!(pins.get("node").map(String::as_str), Some("22"));
}

#[test]
fn global_json_sdk_version_pins_dotnet() {
    let path = Path::new("global.json");
    let mut versions = HashMap::new();
    parse_global_json_content(
        path,
        "{ \"sdk\": { \"version\": \"9.0.100\", \"rollForward\": \"latestMajor\" } }",
        &mut versions,
    )
    .unwrap();
    assert_eq!(versions.get("dotnet").map(String::as_str), Some("9.0.100"));

    // Missing or version-less SDK tables are a no-op, not an error.
    for content in [
        "{}",
        "{ \"sdk\": {} }",
        "{ \"sdk\": { \"version\": \"\" } }",
    ] {
        let mut empty = HashMap::new();
        parse_global_json_content(path, content, &mut empty).unwrap();
        assert!(empty.is_empty(), "content {content:?} must yield no pins");
    }
}

#[test]
fn mise_toml_end_to_end_detection() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("mise.toml"), "[tools]\nripgrep = \"14\"\n").unwrap();
    let detected = detect_versions(dir.path()).unwrap();
    assert_eq!(detected.get("ripgrep").map(String::as_str), Some("14"));
}

#[test]
fn tool_versions_and_go_mod_ignore_comments_and_tabs() {
    let mut versions = HashMap::new();
    parse_tool_versions_content("# node 18.0.0\nnodejs 22.1.0 # lts\n", &mut versions);
    assert_eq!(versions.get("node").map(String::as_str), Some("22.1.0"));
    assert!(!versions.contains_key("#"));

    let mut go_versions = HashMap::new();
    parse_go_mod_content(
        "module example.com/app\n\ngo\t1.23.4 // pinned\n",
        "go",
        &mut go_versions,
    );
    assert_eq!(go_versions.get("go").map(String::as_str), Some("1.23.4"));
}

#[test]
fn rust_pin_skips_incomplete_or_missing_version_dir() {
    let data = tempdir().unwrap();
    let incomplete = data.path().join("versions/rust/1.80.0/bin");
    fs::create_dir_all(&incomplete).unwrap();
    temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || {
        let versions = HashMap::from([("rust".to_string(), "1.80.0".to_string())]);
        let additions = build_path_additions(&versions).unwrap();
        assert!(
            additions.is_empty(),
            "incomplete rust version dir must be skipped: {additions:?}"
        );
    });
}

#[test]
fn package_json_whitespace_engines_does_not_shadow_volta() -> Result<()> {
    let dir = tempdir()?;
    fs::write(
        dir.path().join("package.json"),
        r#"{"volta":{"node":"20.11.0"},"engines":{"node":"   ","bun":""}}"#,
    )?;
    let versions = detect_versions(dir.path())?;
    assert_eq!(versions.get("node").map(String::as_str), Some("20.11.0"));
    assert!(!versions.contains_key("bun"));
    Ok(())
}

#[test]
fn selected_runtime_paths_are_deterministically_sorted() -> Result<()> {
    let data = tempdir()?;
    for (runtime, version) in [("ruby", "3.3.0"), ("go", "1.22.0"), ("python", "3.12.2")] {
        let version_dir = data.path().join("versions").join(runtime).join(version);
        fs::create_dir_all(version_dir.join("bin"))?;
        mark_test_runtime_complete(&version_dir)?;
    }
    let versions: HashMap<String, String> = [
        ("ruby".to_string(), "3.3.0".to_string()),
        ("go".to_string(), "1.22.0".to_string()),
        ("python".to_string(), "3.12.2".to_string()),
    ]
    .into_iter()
    .collect();
    let selected = selected_runtime_paths_in(data.path(), &versions)?;
    let names: Vec<&str> = selected.iter().map(|(rt, _)| rt.as_str()).collect();
    assert_eq!(names, vec!["go", "python", "ruby"]);
    Ok(())
}

#[test]
fn zsh_hook_preserves_previous_exit_status() {
    let zsh_hook = render_hook(HookShell::Zsh, "/tmp/omg.status");
    assert!(zsh_hook.contains("local previous_exit_status=$?"));
    assert!(zsh_hook.contains("return $previous_exit_status"));
}

#[test]
fn hook_and_completion_scripts_bypass_aliases_and_functions() {
    let zsh_hook = render_hook(HookShell::Zsh, "/tmp/omg.status");
    let bash_hook = render_hook(HookShell::Bash, "/tmp/omg.status");
    assert!(zsh_hook.contains(r"\command omg explicit --count"));
    assert!(bash_hook.contains(r"\command omg explicit --count"));
    assert!(!zsh_hook.contains("{ command omg "));
    assert!(!bash_hook.contains("{ command omg "));

    let bash_comp = include_str!("completions/bash.sh");
    let zsh_comp = include_str!("completions/zsh.zsh");
    let fish_comp = include_str!("completions/fish.fish");
    assert!(bash_comp.contains(r"\command omg complete"));
    assert!(zsh_comp.contains(r"\command omg complete"));
    assert!(fish_comp.contains("command omg complete"));
}

#[cfg(unix)]
#[test]
fn bash_reset_path_filters_exact_segments_without_globbing() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("bash")
        .args(["--noprofile", "--norc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("launch bash");
    let bash_hook = render_hook(HookShell::Bash, "/tmp/omg.status");
    let script = format!(
        r#"{bash_hook}
PATH="/venv/bin:/tmp/a[1]/bin:/tmp/a1/bin:/tmp/a[1]/bin:/usr/bin"
VIRTUAL_ENV="/venv"
_OLD_VIRTUAL_PATH="/tmp/a[1]/bin:/usr/bin"
_OMG_PATH_ADDITIONS=("/tmp/a[1]/bin")
_omg_reset_path
printf '%s\n%s\n%s\n' "$PATH" "$_OMG_PATH_PREFIX" "$_OLD_VIRTUAL_PATH"
"#
    );
    child
        .stdin
        .as_mut()
        .expect("bash stdin")
        .write_all(script.as_bytes())
        .expect("write bash fixture");
    let output = child.wait_with_output().expect("wait for bash");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 bash output");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "/venv/bin:/tmp/a1/bin:/tmp/a[1]/bin:/usr/bin",
            "/venv/bin",
            "/usr/bin",
        ]
    );
}
