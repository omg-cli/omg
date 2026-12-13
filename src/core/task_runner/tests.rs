use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

use anyhow::Result;
use tempfile::TempDir;

#[cfg(unix)]
use super::admission::{same_executable_file, validate_venv_python};
use super::discovery::{detect_js_package_manager, detect_js_runtime, parse_package_manager_name};
use super::parallel::{MAX_PARALLEL_TASKS, parse_parallel_task_names, run_on_blocking_worker};
use super::process::{lock_task_setup, validate_executable_command};
#[cfg(unix)]
use super::runtime::{ensure_js_package_manager, matching_path_runtime};
use super::runtime::{matching_js_version, resolve_nvm_alias, runtime_version_satisfies};
use super::watch::{is_ignored_watch_path, process_watch_events};
use super::{Ecosystem, TaskDetector, validate_task_name};

// Keep the exact test names used by the isolated child processes here.
#[cfg(unix)]
mod runtimes;
#[cfg(unix)]
mod virtualenv;

#[cfg(unix)]
#[test]
fn task_runtime_cannot_be_replaced_by_final_environment_paths() {
    const NAME: &str =
        "core::task_runner::tests::task_runtime_cannot_be_replaced_by_final_environment_paths";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    runtimes::check_final_environment_paths();
}

#[cfg(unix)]
#[test]
fn task_preserves_real_python_virtualenv_prefix_and_local_packages() {
    const NAME: &str =
        "core::task_runner::tests::task_preserves_real_python_virtualenv_prefix_and_local_packages";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    virtualenv::check_prefix_and_packages();
}

#[cfg(unix)]
#[test]
fn automatic_venv_cannot_replace_the_reviewed_python_interpreter() {
    const NAME: &str =
        "core::task_runner::tests::automatic_venv_cannot_replace_the_reviewed_python_interpreter";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    virtualenv::check_interpreter_replacement();
}

#[cfg(unix)]
#[test]
fn repeated_tasks_select_numeric_js_installs_and_java_feature_directories() -> Result<()> {
    const NAME: &str = "core::task_runner::tests::repeated_tasks_select_numeric_js_installs_and_java_feature_directories";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    runtimes::check_repeated_tasks()
}

#[cfg(unix)]
#[test]
fn reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing() {
    const NAME: &str = "core::task_runner::tests::reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    runtimes::check_reviewed_path_probe();
}

#[cfg(unix)]
#[test]
fn task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin() {
    const NAME: &str = "core::task_runner::tests::task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    virtualenv::check_reviewed_base();
}

#[cfg(unix)]
#[test]
fn virtualenv_binding_accepts_the_same_base_symlink_or_copy_and_rejects_changes() {
    let owner = tempfile::tempdir().unwrap();
    let base = owner.path().join("base/bin");
    let venv = owner.path().join(".venv");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    let original = base.join("python3");
    let interpreter = venv.join("bin/python3");
    std::fs::write(&original, b"same controlled Python implementation").unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        format!("home = {}\n", base.display()),
    )
    .unwrap();
    std::os::unix::fs::symlink(&original, &interpreter).unwrap();
    assert_eq!(
        validate_venv_python(&venv, Some(&base)).unwrap(),
        base.canonicalize().unwrap()
    );
    std::fs::remove_file(&interpreter).unwrap();
    std::fs::copy(&original, &interpreter).unwrap();
    assert_eq!(
        validate_venv_python(&venv, Some(&base)).unwrap(),
        base.canonicalize().unwrap()
    );
    std::fs::write(&interpreter, b"different unreviewed Python").unwrap();
    assert!(validate_venv_python(&venv, Some(&base)).is_err());
}

#[cfg(unix)]
#[test]
fn missing_manager_cannot_bootstrap_through_unreviewed_corepack() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("corepack");
    let marker = directory.path().join("unreviewed-corepack-executed");
    std::fs::write(
        &binary,
        format!("#!/bin/sh\nprintf executed > '{}'\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let result = temp_env::with_var("PATH", Some(directory.path()), || {
        ensure_js_package_manager("pnpm")
    });
    let error = result.expect_err("unreviewed corepack must not install a package manager");
    assert!(!marker.exists());
    assert!(
        error.to_string().contains("omg tool install pnpm"),
        "bootstrap must direct users through reviewed npm installation: {error:#}"
    );
}

#[cfg(unix)]
#[test]
fn runtime_version_probe_refuses_to_execute_without_advisory_authority() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("node");
    let marker = directory.path().join("executed-unreviewed-runtime");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\nprintf executed > '{}'\nprintf 'v24.22.3\\n'\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let satisfied = temp_env::with_var("PATH", Some(directory.path()), || {
        matching_path_runtime("node", "24.22.3").is_some()
    });
    assert!(
        !marker.exists(),
        "unreviewed runtime executed during automatic version discovery"
    );
    assert!(
        !satisfied,
        "unreviewed runtime was admitted by a version string"
    );
}

#[cfg(unix)]
#[test]
fn completion_refuses_fifo_project_config_without_blocking() -> Result<()> {
    completion_fifo_contract(
        "core::task_runner::tests::completion_refuses_fifo_project_config_without_blocking",
        ".omg.toml",
    )
}

#[cfg(unix)]
#[test]
fn completion_refuses_fifo_package_manifest_without_blocking() -> Result<()> {
    completion_fifo_contract(
        "core::task_runner::tests::completion_refuses_fifo_package_manifest_without_blocking",
        "package.json",
    )
}

#[cfg(unix)]
fn completion_fifo_contract(name: &str, filename: &str) -> Result<()> {
    const CHILD: &str = "OMG_COMPLETION_FIFO_CONTRACT";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        let error = tokio::runtime::Runtime::new()?
            .block_on(crate::cli::commands::complete(
                "bash",
                "",
                "run",
                Some("omg run "),
            ))
            .expect_err("completion must reject a FIFO without waiting for a writer");
        anyhow::ensure!(format!("{error:#}").contains("regular file"), "{error:#}");
        println!("COMPLETION_FIFO_CONTRACT_COMPLETED {name}");
        return Ok(());
    }
    let project = TempDir::new()?;
    nix::unistd::mkfifo(
        &project.path().join(filename),
        nix::sys::stat::Mode::S_IRUSR,
    )?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .current_dir(project.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let timed_out = loop {
        if child.try_wait()?.is_some() {
            break false;
        }
        if std::time::Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    if timed_out {
        child.kill()?;
    }
    let output = child.wait_with_output()?;
    anyhow::ensure!(
        !timed_out,
        "completion blocked on {filename}; isolated child killed and reaped"
    );
    let stdout = String::from_utf8(output.stdout)?;
    anyhow::ensure!(
        output.status.success(),
        "completion child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        stdout.contains(&format!("COMPLETION_FIFO_CONTRACT_COMPLETED {name}"))
            && stdout.contains("1 passed; 0 failed; 0 ignored"),
        "completion child did not execute: {stdout}"
    );
    println!("{stdout}");
    project.close()?;
    Ok(())
}

#[test]
fn task_discovery_refuses_oversized_project_files() -> Result<()> {
    for filename in [".omg.toml", "package.json"] {
        let project = TempDir::new()?;
        let content = if filename == ".omg.toml" {
            format!("#{}\n[scripts]\nbuild='node'\n", "x".repeat(1024 * 1024))
        } else {
            format!(
                r#"{{"scripts":{{"build":"echo build"}},"padding":"{}"}}"#,
                "x".repeat(1024 * 1024)
            )
        };
        fs::write(project.path().join(filename), content)?;
        let result =
            TaskDetector::new(project.path().to_path_buf()).and_then(|detector| detector.detect());
        let error = result.expect_err("task discovery must refuse files larger than 1MiB");
        anyhow::ensure!(format!("{error:#}").contains("exceeds"), "{error:#}");
        project.close()?;
    }
    Ok(())
}

#[test]
fn task_discovery_accepts_regular_file_at_size_limit() -> Result<()> {
    let project = TempDir::new()?;
    let suffix = "\n[scripts]\nbuild='node'\n";
    let content = format!("#{}{}", "x".repeat(1024 * 1024 - 1 - suffix.len()), suffix);
    assert_eq!(content.len(), 1024 * 1024);
    fs::write(project.path().join(".omg.toml"), content)?;
    fs::write(
        project.path().join("package.json"),
        r#"{"scripts":{"build":"echo build"}}"#,
    )?;
    let tasks = TaskDetector::new(project.path().to_path_buf())?.detect()?;
    assert!(
        tasks
            .iter()
            .any(|task| task.name == "build" && task.command == "npm")
    );
    project.close()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn task_discovery_preserves_regular_file_symlink_compatibility() -> Result<()> {
    let project = TempDir::new()?;
    fs::write(
        project.path().join("shared.json"),
        r#"{"scripts":{"build":"echo build"}}"#,
    )?;
    std::os::unix::fs::symlink("shared.json", project.path().join("package.json"))?;
    let tasks = TaskDetector::new(project.path().to_path_buf())?.detect()?;
    assert!(
        tasks
            .iter()
            .any(|task| task.name == "build" && task.command == "npm")
    );
    project.close()?;
    Ok(())
}

#[test]
fn task_names_accept_discovered_node_and_mise_colons() {
    assert!(validate_task_name("build:prod").is_ok());
}

#[test]
fn task_names_reject_shell_metacharacters() {
    assert!(validate_task_name("build;touch /tmp/unsafe").is_err());
}

#[test]
fn executable_commands_allow_relative_path_tools() {
    // Regression: package-name validation rejected `./gradlew`, which this
    // runner itself detects and generates for Gradle projects.
    assert!(validate_executable_command("./gradlew").is_ok());
    assert!(validate_executable_command("./mvnw").is_ok());
    assert!(validate_executable_command("node").is_ok());
    assert!(validate_executable_command("").is_err());
    assert!(validate_executable_command("bad\u{0}cmd").is_err());
    assert!(validate_executable_command("cmd\n").is_err());
}

#[cfg(unix)]
#[test]
fn rustup_proxy_detection_compares_executable_identity() {
    let directory = TempDir::new().unwrap();
    let rustup = directory.path().join("rustup");
    let proxy = directory.path().join("rustc");
    let distro_rustc = directory.path().join("distro-rustc");
    fs::write(&rustup, "rustup").unwrap();
    fs::write(&distro_rustc, "rustc").unwrap();
    std::os::unix::fs::symlink(&rustup, &proxy).unwrap();

    assert!(same_executable_file(&rustup, &proxy));
    assert!(!same_executable_file(&rustup, &distro_rustc));
}

#[test]
fn runtime_pins_require_a_matching_semver_version() {
    assert!(runtime_version_satisfies("20.11.1", "20"));
    assert!(runtime_version_satisfies("20.11.1", "^20.0.0"));
    assert!(runtime_version_satisfies("3.12.7", "3.12"));
    assert!(runtime_version_satisfies("1.22.5", "1.22"));
    assert!(runtime_version_satisfies("20.11.1", "lts"));
    assert!(runtime_version_satisfies("20.11.1", "lts/iron"));
    assert!(runtime_version_satisfies("1.2.3", "latest"));
    assert!(!runtime_version_satisfies("18.20.0", "20"));
    assert!(!runtime_version_satisfies("20.11.1", "not-a-version"));
}

#[test]
fn package_manager_metadata_is_restricted_to_known_executables() {
    assert_eq!(parse_package_manager_name("pnpm@9.15.0").unwrap(), "pnpm");
    assert_eq!(parse_package_manager_name("bun").unwrap(), "bun");
    for invalid in ["./repo-script", "unknown@1.0.0", "npm@", ""] {
        assert!(
            parse_package_manager_name(invalid).is_err(),
            "unsafe packageManager unexpectedly accepted: {invalid:?}"
        );
    }

    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("package.json"),
        r#"{"packageManager":"./repo-script","scripts":{}}"#,
    )
    .unwrap();
    let error = detect_js_package_manager(project.path())
        .expect_err("repo-controlled executable path must fail");
    assert!(error.to_string().contains("Unsupported packageManager"));
}

#[test]
fn js_defaults_select_stable_versions_without_guessing_an_lts_codename() {
    assert_eq!(
        matching_js_version("v24.22.3", "lts").as_deref(),
        Some("24.22.3")
    );
    assert_eq!(
        matching_js_version("1.2.3", "latest").as_deref(),
        Some("1.2.3")
    );
    assert!(matching_js_version("2.0.0-beta.1", "latest").is_none());
    assert!(matching_js_version("24.22.3", "lts/iron").is_none());
    assert!(matching_js_version("invalid", "lts").is_none());
}

#[test]
fn bun_lockfiles_select_bun_unless_metadata_overrides_it() -> Result<()> {
    for marker in ["bun.lock", "bun.lockb"] {
        let dir = TempDir::new()?;
        let manifest = dir.path().join("package.json");
        fs::write(&manifest, "{}")?;
        fs::write(dir.path().join(marker), "")?;
        fs::write(dir.path().join("pnpm-lock.yaml"), "")?;
        assert_eq!(
            detect_js_package_manager(dir.path())?.as_deref(),
            Some("bun")
        );
        fs::write(manifest, r#"{"packageManager":"yarn@4.0.0"}"#)?;
        assert_eq!(
            detect_js_package_manager(dir.path())?.as_deref(),
            Some("yarn")
        );
    }
    Ok(())
}

#[test]
fn package_json_without_manager_metadata_defaults_to_npm() {
    let project = TempDir::new().unwrap();
    fs::write(project.path().join("package.json"), r#"{"scripts":{}}"#).unwrap();

    assert_eq!(
        detect_js_package_manager(project.path())
            .unwrap()
            .as_deref(),
        Some("npm")
    );
    assert_eq!(
        detect_js_runtime(project.path()).unwrap(),
        Some(("node".to_string(), "lts".to_string()))
    );
}

#[test]
fn parallel_task_setup_has_one_process_wide_owner() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let barrier = Arc::new(Barrier::new(4));
    let active = Arc::new(AtomicUsize::new(0));
    let violations = Arc::new(AtomicUsize::new(0));
    let threads = (0..4)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let active = Arc::clone(&active);
            let violations = Arc::clone(&violations);
            std::thread::spawn(move || {
                barrier.wait();
                let _guard = lock_task_setup();
                if active.fetch_add(1, Ordering::SeqCst) != 0 {
                    violations.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                active.fetch_sub(1, Ordering::SeqCst);
            })
        })
        .collect::<Vec<_>>();

    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(violations.load(Ordering::SeqCst), 0);
}

#[test]
fn watch_filter_ignores_common_generated_trees_only() {
    for generated in [
        "target/debug/app",
        "node_modules/pkg/index.js",
        ".git/index",
        "dist/app.js",
        "build/output",
        "out/index.html",
        ".next/cache/item",
        "coverage/report.html",
        "__pycache__/module.pyc",
    ] {
        assert!(
            is_ignored_watch_path(Path::new(generated)),
            "generated path was not ignored: {generated}"
        );
    }
    assert!(!is_ignored_watch_path(Path::new("src/build.rs")));
    assert!(!is_ignored_watch_path(Path::new("tests/output.rs")));
}

#[test]
fn watch_events_coalesce_bursts_arriving_during_a_slow_run() {
    let (sender, receiver) = std::sync::mpsc::channel();
    sender.send(()).unwrap();
    let mut sender_during_run = Some(sender);
    let mut runs = 0;

    process_watch_events(&receiver, std::time::Duration::from_millis(1), || {
        runs += 1;
        if runs == 1 {
            let sender = sender_during_run.take().unwrap();
            for _ in 0..8 {
                sender.send(()).unwrap();
            }
            drop(sender);
        }
    });

    assert_eq!(runs, 2, "events during one run require one follow-up run");
}

#[test]
fn watch_event_burst_before_a_run_is_debounced_once() {
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..8 {
        sender.send(()).unwrap();
    }
    drop(sender);
    let mut runs = 0;

    process_watch_events(&receiver, std::time::Duration::from_millis(1), || runs += 1);

    assert_eq!(runs, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn single_parallel_task_work_uses_a_blocking_worker() {
    let reactor_thread = std::thread::current().id();
    let worker_thread = run_on_blocking_worker(|| Ok(std::thread::current().id()))
        .await
        .unwrap();

    assert_ne!(worker_thread, reactor_thread);
}

#[test]
fn parallel_task_names_reject_empty_entries() {
    let error =
        parse_parallel_task_names("build,,test").expect_err("empty parallel task must be rejected");
    assert!(error.to_string().contains("must not be empty"));
}

#[test]
fn parallel_task_names_are_bounded() {
    let tasks = (0..=MAX_PARALLEL_TASKS)
        .map(|index| format!("task-{index}"))
        .collect::<Vec<_>>()
        .join(",");

    let error = parse_parallel_task_names(&tasks)
        .expect_err("unbounded parallel task fan-out must be rejected");
    assert!(error.to_string().contains("At most 16"));
}

#[test]
fn test_ecosystem_priority() {
    assert!(Ecosystem::Rust.priority() > Ecosystem::Node.priority());
    assert!(Ecosystem::Node.priority() > Ecosystem::Python.priority());
    assert!(Ecosystem::Python.priority() > Ecosystem::Make.priority());
}

#[test]
fn test_config_loading() {
    let temp = TempDir::new().unwrap();
    let config_content = r#"[scripts]
test = "rust"
build = "node"
"#;
    fs::write(temp.path().join(".omg.toml"), config_content).unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    assert_eq!(detector.config.scripts.get("test").unwrap(), "rust");
    assert_eq!(detector.config.scripts.get("build").unwrap(), "node");
}

#[test]
fn package_install_script_does_not_collide_with_synthetic_install_task() {
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts":{"install":"node setup.js"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let install_tasks = detector
        .detect()
        .unwrap()
        .into_iter()
        .filter(|task| task.name == "install")
        .collect::<Vec<_>>();

    assert_eq!(install_tasks.len(), 1);
    assert_eq!(install_tasks[0].command, "npm");
    assert_eq!(install_tasks[0].args, ["run", "install"]);
}

#[tokio::test]
async fn test_resolve_priority() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Rust);
}

#[tokio::test]
async fn test_resolve_using_override() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    // npm-backed package.json tasks belong to the Node ecosystem.
    let matches = detector.resolve("test", Some("node"), false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Node);
}

#[tokio::test]
async fn test_resolve_all() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, true).unwrap();
    assert_eq!(matches.len(), 2);
}

#[tokio::test]
async fn test_resolve_config_override() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();
    fs::write(temp.path().join(".omg.toml"), "[scripts]\ntest = \"node\"").unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Node);

    let explicit = detector.resolve("test", Some("rust"), false).unwrap();
    assert_eq!(explicit.len(), 1);
    assert_eq!(explicit[0].ecosystem, Ecosystem::Rust);
    let all = detector.resolve("test", None, true).unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|task| task.ecosystem == Ecosystem::Rust));
    assert!(all.iter().any(|task| task.ecosystem == Ecosystem::Node));
}

#[test]
fn explicit_task_selection_rejects_unmatched_names_before_fallback() -> Result<()> {
    let project = TempDir::new()?;
    fs::write(project.path().join("Makefile"), "other:\n\t@true\n")?;
    let detector = TaskDetector::new(project.path().to_owned())?;
    let missing = detector.resolve("absent", Some("node"), false).unwrap_err();
    assert!(missing.to_string().contains("ecosystem 'node'"));
    assert!(detector.resolve("absent", None, true).is_err());
    assert!(detector.resolve("absent", None, false)?.is_empty());
    Ok(())
}

#[test]
fn corrupt_project_config_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join(".omg.toml"), "scripts = [").unwrap();

    match TaskDetector::new(temp.path().to_path_buf()) {
        Ok(_) => panic!("corrupt .omg.toml must fail"),
        Err(error) => assert!(error.to_string().contains("Failed to parse")),
    }
}

#[test]
fn missing_task_manifests_are_empty() {
    let temp = TempDir::new().unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let tasks = detector.detect().unwrap();
    assert!(tasks.is_empty());
}

#[cfg(unix)]
#[test]
fn unreadable_package_json_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::task_runner::tests::unreadable_package_json_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("package.json");
    fs::write(&path, r#"{"scripts": {"test": "echo"}}"#).unwrap();
    let original = fs::metadata(&path).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&path).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=core::task_runner::tests::unreadable_package_json_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let result = detector.detect();
    fs::set_permissions(&path, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable package.json must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn invalid_package_json_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("package.json"), "not json").unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let error = detector.detect().unwrap_err();
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn invalid_pyproject_toml_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("pyproject.toml"), "tool = [").unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let error = detector.detect().unwrap_err();
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn resolve_nvm_alias_missing_is_none() {
    let temp = TempDir::new().unwrap();
    assert!(resolve_nvm_alias(temp.path(), "lts").unwrap().is_none());
}

#[test]
fn resolve_nvm_alias_follows_a_chain_to_its_version() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("alias/lts")).unwrap();
    fs::write(temp.path().join("alias/default"), "lts/jod\n").unwrap();
    fs::write(temp.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    assert_eq!(
        resolve_nvm_alias(temp.path(), "default").unwrap(),
        Some("v22.14.0".to_string())
    );
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_ignores_comments_and_blank_lines() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(
        temp.path().join("alias/default"),
        "# selected version\n\n  v22.14.0 # local pin\n",
    )
    .unwrap();
    assert_eq!(
        resolve_nvm_alias(temp.path(), "default").unwrap(),
        Some("v22.14.0".to_string())
    );
    fs::write(temp.path().join("alias/default"), "# no pin\n\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").unwrap().is_none());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_lts_directory_resolves_the_default_lts_alias() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("alias/lts")).unwrap();
    // nvm stores '*' as a literal alias filename on Unix, not a glob.
    fs::write(temp.path().join("alias/lts/*"), "lts/jod\n").unwrap();
    fs::write(temp.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    for requested in ["lts", "lts/*"] {
        assert_eq!(
            resolve_nvm_alias(temp.path(), requested).unwrap(),
            Some("v22.14.0".to_string())
        );
    }
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_rejects_cycles() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(temp.path().join("alias/first"), "second\n").unwrap();
    fs::write(temp.path().join("alias/second"), "first\n").unwrap();
    let error = resolve_nvm_alias(temp.path(), "first").unwrap_err();
    assert!(error.to_string().contains("cycle"), "{error:#}");
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_rejects_parent_traversal() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(temp.path().join("outside"), "v22.14.0\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "../outside").is_err());
    fs::write(temp.path().join("alias/default"), "../outside\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").is_err());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_rejects_symlinks_outside_its_alias_directory() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, "v22.14.0\n").unwrap();
    std::os::unix::fs::symlink(&outside, temp.path().join("alias/default")).unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").is_err());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_unreadable_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::task_runner::tests::resolve_nvm_alias_unreadable_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let temp = TempDir::new().unwrap();
    let alias_dir = temp.path().join("alias");
    fs::create_dir(&alias_dir).unwrap();
    let alias = alias_dir.join("lts");
    fs::write(&alias, "20.11.1\n").unwrap();
    let original = fs::metadata(&alias).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&alias).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=core::task_runner::tests::resolve_nvm_alias_unreadable_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = resolve_nvm_alias(temp.path(), "lts");
    fs::set_permissions(&alias, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable nvm alias must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[cfg(unix)]
#[test]
fn inherited_non_utf8_environment_returns_an_error() {
    use super::environment::command_environment;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    const NAME: &str = "core::task_runner::tests::inherited_non_utf8_environment_returns_an_error";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    let invalid = OsStr::from_bytes(b"OMG_TASK_INVALID_\xff");
    let valid = OsStr::new("OMG_TASK_VALUE");
    for (key, value, expected) in [
        (invalid, valid, "Environment name is not UTF-8"),
        (valid, invalid, "Environment value is not UTF-8"),
    ] {
        temp_env::with_var(key, Some(value), || {
            let error = command_environment(&Command::new("sh"))
                .expect_err("the task environment requires UTF-8");
            assert_eq!(error.to_string(), expected);
            let mut command = Command::new("sh");
            command.env_remove(key);
            let cleared = command_environment(&command).expect("removed bytes are irrelevant");
            if let Some(name) = key.to_str() {
                assert!(!cleared.contains_key(name));
                command.env(key, "override");
                let replaced =
                    command_environment(&command).expect("replaced bytes are irrelevant");
                assert_eq!(replaced[name], "override");
            }
        });
    }
}
