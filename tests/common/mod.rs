//! OMG Test Infrastructure - Fortune 500 Grade
//!
//! Comprehensive testing utilities, fixtures, mocks, and helpers
//! for enterprise-grade test coverage.
// The single `unsafe` block in `init_test_env` is deliberate and documented
// inline; this module-level expectation keeps the crate-wide
// `unsafe_code = "warn"` lint from flagging it while still erroring if a new
// unreviewed unsafe block appears here.
#![expect(unsafe_code)]

pub mod assertions;
pub mod fixtures;
pub mod mocks;

#[cfg(test)]
#[path = "../../src/core/testing/isolated.rs"]
pub(crate) mod isolated_fixture;

use anyhow::Result;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Once;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

// Re-export serial_test for use in test files.
pub use serial_test::serial;

// ═══════════════════════════════════════════════════════════════════════════════
// TEST CONFIGURATION
// ═══════════════════════════════════════════════════════════════════════════════

static INIT: Once = Once::new();

/// Initialize test environment (called once per test run)
///
/// Note: Environment variables are set once at initialization. Tests that need
/// to modify environment variables should use [`with_test_env`] inside a
/// `#[serial]`-marked test instead of mutating the process environment.
pub fn init_test_env() {
    INIT.call_once(|| {
        // SAFETY: This is the suite's single deliberate process-environment
        // mutation outside a scoped guard. The three constants are written
        // once via `Once::call_once` before tests mutate environment state
        // under `#[serial]`. Child processes either receive explicit values
        // from `run_omg_with_options` or inherit these stable constants.
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "1");
            std::env::set_var("OMG_DISABLE_TELEMETRY", "1");
            std::env::set_var("OMG_LOG_LEVEL", "warn");
        }
    });
}

/// Run `f` with scoped process environment variables.
///
/// Thin wrapper over `temp_env::with_vars` so individual tests never need
/// `unsafe` blocks or manual restore logic; variables are restored when `f`
/// returns. Use it within a `#[serial]`-marked test (or while holding the
/// suite's environment lock) so no other thread observes the mutated values.
pub fn with_test_env<R>(vars: &[(&str, &str)], f: impl FnOnce() -> R) -> R {
    let vars: Vec<(&str, Option<&str>)> = vars
        .iter()
        .map(|&(key, value)| (key, Some(value)))
        .collect();
    temp_env::with_vars(vars, f)
}

/// Test configuration flags
#[derive(Debug, Clone)]
pub struct TestConfig {
    pub run_system_tests: bool,
    pub run_network_tests: bool,
    pub run_destructive_tests: bool,
    pub target_distro: Option<String>,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            run_system_tests: env::var("OMG_RUN_SYSTEM_TESTS")
                .map(|v| v == "1")
                .unwrap_or(cfg!(feature = "docker_tests")),
            run_network_tests: env::var("OMG_RUN_NETWORK_TESTS")
                .map(|v| v == "1")
                .unwrap_or(cfg!(feature = "docker_tests")),
            run_destructive_tests: env::var("OMG_RUN_DESTRUCTIVE_TESTS")
                .map(|v| v == "1")
                .unwrap_or(cfg!(feature = "docker_tests")),
            target_distro: env::var("OMG_TEST_DISTRO").ok(),
        }
    }
}

impl TestConfig {
    pub fn skip_if_no_system(&self, test_name: &str) -> bool {
        if self.run_system_tests {
            false
        } else {
            eprintln!("⏭️  Skipping {test_name} (set OMG_RUN_SYSTEM_TESTS=1)");
            true
        }
    }

    pub fn skip_if_no_network(&self, test_name: &str) -> bool {
        if self.run_network_tests {
            false
        } else {
            eprintln!("⏭️  Skipping {test_name} (set OMG_RUN_NETWORK_TESTS=1)");
            true
        }
    }

    pub fn skip_if_no_destructive(&self, test_name: &str) -> bool {
        if self.run_destructive_tests {
            false
        } else {
            eprintln!("⏭️  Skipping {test_name} (set OMG_RUN_DESTRUCTIVE_TESTS=1)");
            true
        }
    }

    pub fn is_arch(&self) -> bool {
        self.target_distro.as_deref() == Some("arch") || Path::new("/etc/arch-release").exists()
    }

    pub fn is_debian(&self) -> bool {
        self.target_distro.as_deref() == Some("debian")
            || (Path::new("/etc/debian_version").exists() && !self.is_ubuntu())
    }

    pub fn is_ubuntu(&self) -> bool {
        self.target_distro.as_deref() == Some("ubuntu")
            || fs::read_to_string("/etc/os-release").is_ok_and(|s| s.contains("Ubuntu"))
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// COMMAND EXECUTION
// ═══════════════════════════════════════════════════════════════════════════════

/// Result from running an OMG command
#[derive(Debug, Clone)]
pub struct CommandResult {
    pub success: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Snapshot entry for verifying that read-only operations do not mutate a
/// filesystem fixture tree.
#[derive(Debug, PartialEq, Eq)]
pub struct FixtureEntry {
    pub directory: bool,
    pub len: u64,
    pub modified: std::time::SystemTime,
    pub readonly: bool,
    pub bytes: Vec<u8>,
    #[cfg(unix)]
    pub identity: (u64, u64, u32, u32, u32, i64, i64, i64, i64),
}

/// Capture an immutable snapshot of all files and directories under `root`.
/// Reads may update atime; content, identity, ownership, permissions, mtime
/// and ctime must not change.
pub fn fixture_snapshot(
    root: &std::path::Path,
) -> anyhow::Result<std::collections::BTreeMap<std::path::PathBuf, FixtureEntry>> {
    fn visit(
        root: &std::path::Path,
        path: &std::path::Path,
        state: &mut std::collections::BTreeMap<std::path::PathBuf, FixtureEntry>,
    ) -> anyhow::Result<()> {
        let metadata = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            metadata.is_dir() || metadata.is_file(),
            "special fixture file: {}",
            path.display()
        );
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            (
                metadata.dev(),
                metadata.ino(),
                metadata.mode(),
                metadata.uid(),
                metadata.gid(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        };
        state.insert(
            path.strip_prefix(root)?.to_path_buf(),
            FixtureEntry {
                directory: metadata.is_dir(),
                len: metadata.len(),
                modified: metadata.modified()?,
                readonly: metadata.permissions().readonly(),
                bytes: if metadata.is_file() {
                    std::fs::read(path)?
                } else {
                    Vec::new()
                },
                #[cfg(unix)]
                identity,
            },
        );
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path)? {
                visit(root, &entry?.path(), state)?;
            }
        }
        Ok(())
    }
    let mut state = std::collections::BTreeMap::new();
    visit(root, root, &mut state)?;
    Ok(state)
}

impl CommandResult {
    pub fn combined_output(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    pub fn contains(&self, needle: &str) -> bool {
        self.stdout.contains(needle) || self.stderr.contains(needle)
    }

    pub fn stdout_contains(&self, needle: &str) -> bool {
        self.stdout.contains(needle)
    }

    pub fn stderr_contains(&self, needle: &str) -> bool {
        self.stderr.contains(needle)
    }

    pub fn assert_success(&self) {
        assert!(
            self.success,
            "Command failed with exit code {}:\nstdout: {}\nstderr: {}",
            self.exit_code, self.stdout, self.stderr
        );
    }

    pub fn assert_failure(&self) {
        assert!(
            !self.success,
            "Command unexpectedly succeeded:\nstdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
    }

    pub fn assert_stdout_contains(&self, needle: &str) {
        assert!(
            self.stdout.contains(needle),
            "stdout does not contain '{}'\nstdout: {}",
            needle,
            self.stdout
        );
    }

    pub fn assert_stderr_contains(&self, needle: &str) {
        assert!(
            self.stderr.contains(needle),
            "stderr does not contain '{}'\nstderr: {}",
            needle,
            self.stderr
        );
    }

    pub fn assert_no_ansi(&self) {
        assert!(
            !self.combined_output().contains("\u{1b}["),
            "redirected output contains ANSI escapes\nstdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
    }
}

/// Remove inherited Git selectors before applying child-local fixture overrides.
pub fn clear_git_environment(command: &mut Command) {
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(key);
        }
    }
}

pub fn fixture_program_hash(path: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    let mut file = fs::File::open(path).expect("admitted fixture program");
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = file
            .read(&mut buffer)
            .expect("admitted fixture program bytes");
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    format!("{:x}", hash.finalize())
}

pub(crate) fn fixture_cli_path() -> PathBuf {
    let original = PathBuf::from(env!("CARGO_BIN_EXE_omg"));
    let Some(receipt) = env::var_os("OMG_CONTRACT_CLI_ROOT_FIXTURE") else {
        return original;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let receipt = PathBuf::from(receipt);
        assert!(receipt.is_absolute());
        let directory = receipt.parent().expect("protected CLI receipt directory");
        assert_eq!(
            directory
                .canonicalize()
                .expect("canonical receipt directory"),
            directory
        );
        let parent = fs::symlink_metadata(directory).expect("CLI receipt directory metadata");
        assert!(parent.is_dir() && parent.uid() == 0 && parent.mode() & 0o022 == 0);
        let metadata = fs::symlink_metadata(&receipt).expect("CLI receipt metadata");
        assert!(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.mode() & 0o022 == 0
                && metadata.len() <= 4096
        );
        #[derive(serde::Deserialize)]
        struct Receipt {
            original: PathBuf,
            copy: PathBuf,
            sha256: String,
        }
        let receipt: Receipt =
            serde_json::from_slice(&fs::read(&receipt).expect("CLI receipt bytes"))
                .expect("typed CLI receipt");
        assert_eq!(
            receipt.original, original,
            "receipt must bind the compiled CLI source"
        );
        assert_eq!(
            receipt.copy.parent(),
            Some(directory),
            "CLI copy must stay in the protected receipt directory"
        );
        let metadata = fs::symlink_metadata(&receipt.copy).expect("CLI copy metadata");
        assert!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0);
        assert_eq!(
            fixture_program_hash(&receipt.copy),
            receipt.sha256,
            "CLI copy must match the admitted original bytes"
        );
        receipt.copy
    }
    #[cfg(not(unix))]
    panic!("root CLI fixture receipts require Unix ownership checks: {receipt:?}");
}

/// Build a direct Git command for a disposable repository.
pub fn fixture_git_command(dir: &Path) -> Command {
    let mut command = Command::new("git");
    clear_git_environment(&mut command);
    command
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

/// Check discovery after private initialization, before further Git writes.
pub fn assert_fixture_git_identity(dir: &Path) {
    for (flag, expected) in [
        ("--show-toplevel", dir.to_path_buf()),
        ("--absolute-git-dir", dir.join(".git")),
    ] {
        let output = fixture_git_command(dir)
            .args(["rev-parse", flag])
            .output()
            .expect("discover fixture repository");
        assert!(
            output.status.success(),
            "fixture discovery failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let discovered = String::from_utf8(output.stdout).expect("UTF-8 fixture path");
        assert_eq!(
            Path::new(discovered.trim()).canonicalize().unwrap(),
            expected.canonicalize().unwrap(),
            "Git must discover the intended private fixture for {flag}"
        );
    }
}

/// Run an OMG command
pub fn run_omg(args: &[&str]) -> CommandResult {
    run_omg_with_options(args, None, &[])
}

/// Run an OMG command in a specific directory
pub fn run_omg_in_dir(args: &[&str], dir: &Path) -> CommandResult {
    run_omg_with_options(args, Some(dir), &[])
}

/// Run an OMG command with environment variables
pub fn run_omg_with_env(args: &[&str], env_vars: &[(&str, &str)]) -> CommandResult {
    run_omg_with_options(args, None, env_vars)
}

/// Run an OMG command with full options
fn command_timeout(env_vars: &[(&str, &str)]) -> Duration {
    let configured = env_vars
        .iter()
        .find(|(key, _)| *key == "OMG_TEST_COMMAND_TIMEOUT_SECS")
        .map(|(_, value)| (*value).to_string())
        .or_else(|| env::var("OMG_TEST_COMMAND_TIMEOUT_SECS").ok());
    configured
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map_or(Duration::from_mins(1), Duration::from_secs)
}

pub fn run_omg_with_options(
    args: &[&str],
    dir: Option<&Path>,
    env_vars: &[(&str, &str)],
) -> CommandResult {
    let home = TempDir::new().expect("Failed to create isolated home");
    let result = run_omg_with_home(args, dir, env_vars, home.path());
    home.close().expect("Failed to clean isolated CLI home");
    result
}

fn run_omg_with_home(
    args: &[&str],
    dir: Option<&Path>,
    env_vars: &[(&str, &str)],
    home: &Path,
) -> CommandResult {
    run_omg_with_home_without_env(args, dir, env_vars, home, &[])
}

fn run_omg_with_home_without_env(
    args: &[&str],
    dir: Option<&Path>,
    env_vars: &[(&str, &str)],
    home: &Path,
    removed_env: &[&str],
) -> CommandResult {
    #[cfg(not(debug_assertions))]
    panic!("Hermetic CLI tests require the debug profile; release binaries ignore OMG_TEST_MODE");
    let start = Instant::now();
    let command_timeout = command_timeout(env_vars);

    let cli = fixture_cli_path();
    if let Some(expected) = std::env::var_os("OMG_CONTRACT_EXPECTED_CLI") {
        let original = Path::new(env!("CARGO_BIN_EXE_omg"));
        if cli == original {
            assert_eq!(
                original.canonicalize().expect("CLI executable exists"),
                Path::new(&expected)
                    .canonicalize()
                    .expect("Receipt subject exists"),
                "CLI fixture executable differs from the admitted receipt subject"
            );
        } else {
            assert_eq!(
                Path::new(&expected),
                original,
                "protected CLI receipt must bind the admitted original path"
            );
        }
    }
    let mut cmd = Command::new(cli);
    clear_git_environment(&mut cmd);
    cmd.args(args)
        .env("OMG_TEST_MODE", "1")
        .env("OMG_DISABLE_DAEMON", "1")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Never inherit host home/cache paths. Explicit overrides are applied below,
    // including deliberately invalid HOME values used by security tests.
    cmd.env("HOME", home);
    for (key, relative_path) in [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_RUNTIME_DIR", ".run"),
        ("XDG_CONFIG_DIRS", ".config"),
        ("XDG_DATA_DIRS", ".local/share"),
        ("OMG_DATA_DIR", ".local/share/omg"),
        ("OMG_CONFIG_DIR", ".config/omg"),
        ("OMG_CACHE_DIR", ".cache/omg"),
        ("NVM_DIR", ".nvm"),
    ] {
        let path = home.join(relative_path);
        fs::create_dir_all(&path).expect("Failed to create isolated CLI directory");
        cmd.env(key, path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(home.join(".run"), fs::Permissions::from_mode(0o700))
            .expect("Failed to secure isolated runtime directory");
    }
    if !env_vars.iter().any(|(key, _)| *key == "OMG_TEST_DISTRO") {
        cmd.env("OMG_TEST_DISTRO", "arch");
    }

    if let Some(d) = dir {
        cmd.current_dir(d);
    }

    for (key, value) in env_vars {
        cmd.env(key, value);
    }
    for key in removed_env {
        cmd.env_remove(key);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().expect("Failed to execute omg");
    #[cfg(unix)]
    let terminate_group = {
        let group =
            nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("child PID fits pid_t"));
        move || match nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(error) => panic!("Failed to terminate test process group: {error}"),
        }
    };

    // Drain both pipes on dedicated threads so a chatty child can never fill
    // the OS pipe buffer and block on write while we enforce the timeout.
    let mut stdout_pipe = child.stdout.take().expect("invariant: stdout is piped");
    let mut stderr_pipe = child.stderr.take().expect("invariant: stderr is piped");
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    let stdout_handle = thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = stdout_pipe.read_to_end(&mut buffer).map(|_| buffer);
        let _ = stdout_tx.send(result);
    });
    let stderr_handle = thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = stderr_pipe.read_to_end(&mut buffer).map(|_| buffer);
        let _ = stderr_tx.send(result);
    });

    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() >= command_timeout {
                    timed_out = true;
                    #[cfg(unix)]
                    terminate_group();
                    let _ = child.kill();
                    break;
                }

                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("Failed waiting for omg process: {error}"),
        }
    }

    #[cfg(unix)]
    terminate_group();
    let output_status = child.wait().expect("Failed to reap omg process");
    let drain_timeout = Duration::from_secs(1);
    let stdout_bytes = stdout_rx
        .recv_timeout(drain_timeout)
        .expect("stdout drain exceeded its deadline after process-group cleanup")
        .expect("Failed reading command stdout");
    let stderr_bytes = stderr_rx
        .recv_timeout(drain_timeout)
        .expect("stderr drain exceeded its deadline after process-group cleanup")
        .expect("Failed reading command stderr");
    stdout_handle.join().expect("stdout reader panicked");
    stderr_handle.join().expect("stderr reader panicked");
    let mut stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    if timed_out {
        if !stderr.ends_with('\n') && !stderr.is_empty() {
            stderr.push('\n');
        }
        let _ = write!(
            stderr,
            "[test harness timeout] command exceeded {:?}: omg {}",
            command_timeout,
            args.join(" ")
        );
    }

    CommandResult {
        success: output_status.success(),
        exit_code: output_status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr,
    }
}

/// Run a raw shell command
fn run_shell(cmd: &str) -> CommandResult {
    let output = Command::new("sh")
        .args(["-c", cmd])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("Failed to execute shell command");

    CommandResult {
        success: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// TEST PROJECT HELPERS
// ═══════════════════════════════════════════════════════════════════════════════

/// Native fixture skips are explicit; an admitted Arch run must require them.
#[cfg(feature = "arch")]
pub fn native_arch_fixture_available() -> bool {
    #[cfg(unix)]
    let ordinary = !nix::unistd::Uid::effective().is_root();
    #[cfg(not(unix))]
    let ordinary = false;
    // Read the real host identity: init_test_env intentionally sets mock mode
    // in this test process, so library distro detection would select the mock.
    let identity = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|contents| {
            contents.lines().find_map(|line| {
                line.strip_prefix("ID=")
                    .map(|id| id.trim().trim_matches(['\'', '"']).to_owned())
            })
        });
    let available = cfg!(target_os = "linux")
        && ordinary
        && matches!(identity.as_deref(), Some("arch" | "omarchy"));
    if env::var_os("OMG_CONTRACT_REQUIRE_NATIVE_ARCH").is_some() {
        assert!(
            available && identity.as_deref() == Some("arch"),
            "native Arch contract requires actual Arch and an ordinary UID"
        );
    }
    if available {
        #[cfg(unix)]
        eprintln!(
            "[native-arch-fixture] uid={} actual_id={}",
            nix::unistd::Uid::effective().as_raw(),
            identity.as_deref().unwrap()
        );
    } else {
        eprintln!("[native-arch-fixture-skip] requires actual Arch and an ordinary UID");
    }
    available
}

/// A test project with managed temp directory
pub struct TestProject {
    pub dir: TempDir,
    pub home_dir: TempDir,
    pub data_dir: TempDir,
    pub config_dir: TempDir,
    pub pacman_root: TempDir,
    pub config: TestConfig,
}

/// Seed the real owned runtime cache format for a synthetic installed fixture.
///
/// This establishes controlled test evidence only; downloaded runtimes must use
/// the production publisher and advisory providers.
#[cfg(unix)]
pub fn seed_runtime_advisory_fixture(
    project: &TestProject,
    runtime: &str,
    requested: &str,
) -> Result<()> {
    seed_runtime_advisory_fixture_at(
        project.data_dir.path(),
        project.config_dir.path(),
        runtime,
        requested,
    )
}

#[cfg(unix)]
pub fn seed_runtime_advisory_fixture_at(
    data_dir: &Path,
    config_dir: &Path,
    runtime: &str,
    requested: &str,
) -> Result<()> {
    use serde::Serialize;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    #[derive(Serialize)]
    struct Identity<'a> {
        schema_version: u32,
        runtime: &'a str,
        requested: &'a str,
        version: String,
        vendor: &'a str,
        build: &'a str,
        source_url: &'a str,
        artifact_sha256: String,
        components: BTreeMap<String, String>,
    }

    #[derive(Serialize)]
    struct Query<'a> {
        runtime: &'a str,
        vendor: &'a str,
        version: &'a str,
        os: &'a str,
        arch: &'a str,
    }

    let root = data_dir
        .join("versions")
        .join(runtime)
        .join(requested)
        .canonicalize()?;
    fs::write(root.join(".omg-install-complete"), format!("{requested}\n"))?;
    let mut pending = vec![root.clone()];
    let mut rows: BTreeMap<PathBuf, (&str, u32, String, u64)> = BTreeMap::new();
    let mut total = 0_u64;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let relative = path.strip_prefix(&root)?.to_path_buf();
            if relative.components().count() == 1
                && matches!(
                    relative.to_str(),
                    Some(".omg-install-complete" | ".omg-installing")
                )
            {
                continue;
            }
            anyhow::ensure!(
                rows.len() < 4096,
                "Synthetic runtime fixture exceeds entry bound"
            );
            let metadata = fs::symlink_metadata(&path)?;
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_dir() {
                rows.insert(relative, ("directory", mode, String::new(), 0));
                pending.push(path);
            } else if metadata.is_file() {
                if relative == Path::new(".omg-npm-advisory-review.json") {
                    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
                    let checked: jiff::Timestamp = value
                        .as_object_mut()
                        .and_then(|object| object.remove("reviewed_at"))
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .ok_or_else(|| anyhow::anyhow!("Missing synthetic npm review timestamp"))?
                        .parse()?;
                    let now = jiff::Timestamp::now();
                    anyhow::ensure!(
                        checked <= now && now.as_second() - checked.as_second() <= 1800,
                        "Stale synthetic npm review"
                    );
                    let bytes = serde_json::to_vec(&value)?;
                    rows.insert(
                        relative,
                        (
                            "file",
                            mode,
                            hex::encode(Sha256::digest(&bytes)),
                            bytes.len() as u64,
                        ),
                    );
                    continue;
                }
                anyhow::ensure!(
                    metadata.len() <= 256 * 1024 * 1024,
                    "Synthetic runtime fixture file exceeds bound"
                );
                let mut file = fs::File::open(&path)?;
                let mut digest = Sha256::new();
                let mut bytes = 0_u64;
                let mut buffer = vec![0_u8; 65536];
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    bytes += count as u64;
                    total += count as u64;
                    anyhow::ensure!(
                        total <= 512 * 1024 * 1024,
                        "Synthetic runtime fixture exceeds byte bound"
                    );
                    digest.update(&buffer[..count]);
                }
                anyhow::ensure!(
                    bytes == metadata.len(),
                    "Synthetic runtime fixture changed while hashing"
                );
                rows.insert(
                    relative,
                    ("file", mode, hex::encode(digest.finalize()), bytes),
                );
            } else if metadata.is_symlink() {
                anyhow::ensure!(
                    path.canonicalize()?.starts_with(&root),
                    "Synthetic runtime fixture link escapes its version"
                );
                rows.insert(
                    relative,
                    (
                        "symlink",
                        mode,
                        fs::read_link(path)?
                            .to_str()
                            .ok_or_else(|| anyhow::anyhow!("Non-UTF8 fixture link"))?
                            .to_owned(),
                        0,
                    ),
                );
            } else {
                anyhow::bail!("Synthetic runtime fixture contains a special file");
            }
        }
    }
    let content_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&rows)?));
    let vendor = match runtime {
        "node" => "nodejs",
        "python" => "cpython",
        "go" => "golang",
        "rust" => "rust-lang",
        "ruby" => "ruby-lang",
        "java" => "temurin",
        "bun" => "oven-sh",
        "pi" => "earendil-works",
        "deno" => "denoland",
        "zig" => "ziglang",
        "dotnet" => "microsoft",
        "erlang" => "erlang",
        "php" => "php",
        "swift" => "swiftlang",
        _ => "unmapped",
    };
    let mut exact = requested
        .trim_start_matches('v')
        .split('-')
        .next()
        .unwrap_or(requested)
        .to_owned();
    while exact.split('.').count() < 3 {
        exact.push_str(".0");
    }
    let identity = Identity {
        schema_version: 1,
        runtime,
        requested,
        version: exact.clone(),
        vendor,
        build: "controlled integration fixture",
        source_url: "https://github.com/omg-cli/omg",
        artifact_sha256: content_sha256.clone(),
        components: BTreeMap::new(),
    };
    let identity_bytes = serde_json::to_vec(&identity)?;
    let identity_sha256 = hex::encode(Sha256::digest(&identity_bytes));
    let policy = omg_lib::core::security::policy::SecurityPolicy::load_optional(
        config_dir.join("policy.toml"),
    )?;
    let policy_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&policy)?));
    let now = jiff::Timestamp::now();
    let (os, arch) = if runtime == "rust" {
        if requested.ends_with("x86_64-unknown-linux-gnu")
            || requested.ends_with("x86_64-unknown-linux-musl")
        {
            ("linux", "x86_64")
        } else if requested.ends_with("aarch64-unknown-linux-gnu")
            || requested.ends_with("aarch64-unknown-linux-musl")
        {
            ("linux", "aarch64")
        } else if requested.ends_with("x86_64-apple-darwin") {
            ("macos", "x86_64")
        } else if requested.ends_with("aarch64-apple-darwin") {
            ("macos", "aarch64")
        } else {
            (std::env::consts::OS, std::env::consts::ARCH)
        }
    } else {
        (std::env::consts::OS, std::env::consts::ARCH)
    };
    let query = Query {
        runtime,
        vendor,
        version: &exact,
        os,
        arch,
    };
    let assessed = vendor != "unmapped";
    let coverage = if assessed { "assessed" } else { "unknown" };
    let gaps = if assessed {
        vec![]
    } else {
        vec![format!(
            "No supported runtime advisory product mapping exists for {runtime}"
        )]
    };
    let source_hash = hex::encode(Sha256::digest(b"controlled integration fixture"));
    let report = serde_json::json!({"schema_version":1,"identity":query,"checked_at":now,"coverage":coverage,"findings":[],"gaps":gaps,"sources":[{
        "name":"controlled-integration-fixture","url":"https://github.com/omg-cli/omg","revision":"fixture-v1",
        "payload_sha256":source_hash,"checked_at":now,"complete":assessed
    }]});
    let uid = nix::unistd::getuid().as_raw();
    let euid = nix::unistd::geteuid().as_raw();
    let accepted_review = if assessed {
        None
    } else {
        let semantic = serde_json::to_vec(&(
            coverage,
            Vec::<serde_json::Value>::new(),
            &gaps,
            vec![(
                "controlled-integration-fixture",
                "https://github.com/omg-cli/omg",
                Some("fixture-v1"),
                &source_hash,
                false,
            )],
        ))?;
        let provenance = serde_json::json!({"runtime":runtime,"source":"https://omg-advisories.latham.workers.dev/v1/runtimes/","payload_sha256":hex::encode(Sha256::digest(semantic))});
        let origin = omg_lib::package_managers::types::SecurityOrigin::RuntimeVendor {
            runtime: runtime.into(),
            vendor: vendor.into(),
        };
        let identity = (
            runtime,
            &exact,
            &origin,
            Some(arch),
            Option::<(String, String)>::None,
            Vec::<String>::new(),
        );
        let record = serde_json::to_string(&(
            identity,
            Some(omg_lib::core::security::vulnerability::UnknownCoverage::EvidenceUnavailable),
            provenance,
        ))?;
        let context = serde_json::to_string(&(
            "omg-runtime-admission-v1",
            &root,
            &query,
            &content_sha256,
            &identity_sha256,
            &policy_sha256,
            uid,
            euid,
        ))?;
        Some(hex::encode(Sha256::digest(serde_json::to_vec(&(
            "omg-advisory-risk-with-coverage-v1",
            context,
            Option::<&str>::None,
            vec![record],
        ))?)))
    };
    let record = serde_json::json!({"schema_version":1,"destination":root,"query":query,"content_sha256":content_sha256,
        "identity_sha256":identity_sha256,"policy_sha256":policy_sha256,"local_gaps":gaps,"uid":uid,"euid":euid,"report":report,"accepted_review":accepted_review});
    let directory = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Fixture has no versions parent"))?
        .join(".security");
    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let key = hex::encode(Sha256::digest(serde_json::to_vec(&root)?));
    for (suffix, bytes) in [
        ("identity", identity_bytes),
        ("admission", serde_json::to_vec(&record)?),
    ] {
        let path = directory.join(format!("{key}.{suffix}.json"));
        fs::write(&path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Build an owned Pi/npm/Node fixture with a frozen complete local inventory.
#[cfg(unix)]
pub fn seed_pi_runtime_fixture(
    project: &TestProject,
    version: &str,
    node_version: &str,
) -> Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    let package = "@earendil-works/pi-coding-agent";
    let node_root = project
        .data_dir
        .path()
        .join("versions/node")
        .join(node_version)
        .canonicalize()?;
    let node = node_root.join("bin/node");
    fs::write(
        &node,
        format!(
            "#!/bin/sh\nif [ \"${{1:-}}\" = '--version' ]; then printf '%s\\n' 'v{node_version}';\nelif [ \"$#\" -ge 1 ] && [ -f \"$1\" ]; then exec \"$@\";\nelse printf '%s\\n' 'fixture-node-{node_version}'; fi\n"
        ),
    )?;
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755))?;
    let npm_root = node_root.join("lib/node_modules/npm");
    fs::create_dir_all(npm_root.join("bin"))?;
    fs::write(npm_root.join("package.json"), br#"{"version":"11.15.0"}"#)?;
    let npm_cli = npm_root.join("bin/npm-cli.js");
    fs::write(
        &npm_cli,
        "#!/bin/sh\necho 'cached Pi selection must not run npm' >&2\nexit 97\n",
    )?;
    fs::set_permissions(&npm_cli, fs::Permissions::from_mode(0o755))?;
    symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        node_root.join("bin/npm"),
    )?;
    let mut pending = vec![npm_root, node_root.join("bin/npm"), node.clone()];
    let mut identity = BTreeMap::new();
    while let Some(path) = pending.pop() {
        let relative = path
            .strip_prefix(&node_root)?
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Non-UTF8 npm fixture path"))?
            .to_owned();
        let target = path.canonicalize()?;
        let metadata = fs::symlink_metadata(&target)?;
        identity.insert(
            format!("metadata:{relative}"),
            hex::encode(Sha256::digest(
                format!("{}:{}:{}", metadata.mode(), metadata.uid(), metadata.gid()).as_bytes(),
            )),
        );
        if fs::symlink_metadata(&path)?.is_symlink() {
            identity.insert(
                format!("link:{relative}"),
                hex::encode(Sha256::digest(
                    target
                        .strip_prefix(&node_root)?
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("Non-UTF8 npm fixture link"))?
                        .as_bytes(),
                )),
            );
        }
        if metadata.is_dir() {
            identity.insert(
                format!("directory:{relative}"),
                hex::encode(Sha256::digest([])),
            );
            for child in fs::read_dir(&path)? {
                pending.push(child?.path());
            }
        } else {
            identity.insert(relative, hex::encode(Sha256::digest(fs::read(path)?)));
        }
    }
    let runtime_content_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&identity)?));
    let prefix = project
        .data_dir
        .path()
        .join("versions/pi")
        .join(version)
        .canonicalize()?;
    let payload = prefix.join("node_modules").join(package);
    fs::create_dir_all(payload.join("dist"))?;
    fs::create_dir_all(prefix.join("node_modules/.bin"))?;
    fs::create_dir_all(prefix.join("node_modules/pi-fixture-dependency"))?;
    fs::write(
        payload.join("package.json"),
        serde_json::to_vec(
            &serde_json::json!({"name":package,"version":version,"bin":{"pi":"dist/cli.js"}}),
        )?,
    )?;
    let entrypoint = payload.join("dist/cli.js");
    fs::write(
        &entrypoint,
        format!("#!/bin/sh\nprintf '%s\\n' 'fixture-pi-{version}'\n"),
    )?;
    fs::set_permissions(&entrypoint, fs::Permissions::from_mode(0o755))?;
    fs::write(
        prefix.join("node_modules/pi-fixture-dependency/package.json"),
        br#"{"name":"pi-fixture-dependency","version":"1.0.0"}"#,
    )?;
    symlink(
        "../@earendil-works/pi-coding-agent/dist/cli.js",
        prefix.join("node_modules/.bin/pi"),
    )?;
    let integrity = "sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    let lock = serde_json::json!({"lockfileVersion":3,"packages":{
        "":{"dependencies":{package:version}},
        format!("node_modules/{package}"):{"version":version,"resolved":format!("https://registry.npmjs.org/{package}/-/pi-coding-agent-{version}.tgz"),"integrity":integrity,"dependencies":{"pi-fixture-dependency":"1.0.0"}},
        "node_modules/pi-fixture-dependency":{"version":"1.0.0","resolved":"https://registry.npmjs.org/pi-fixture-dependency/-/pi-fixture-dependency-1.0.0.tgz","integrity":integrity}
    }});
    let lock_bytes = serde_json::to_vec(&lock)?;
    fs::write(prefix.join("package-lock.json"), &lock_bytes)?;
    fs::write(
        prefix.join("package.json"),
        br#"{"name":"omg-managed-tool","version":"0.0.0","private":true}"#,
    )?;
    let quote = |path: &Path| -> Result<String> {
        Ok(format!(
            "'{}'",
            path.to_str()
                .ok_or_else(|| anyhow::anyhow!("Non-UTF8 Pi fixture path"))?
                .replace('\'', "'\\''")
        ))
    };
    fs::write(
        prefix.join("bin/pi"),
        format!(
            "#!/bin/sh\nexec {} {} \"$@\"\n",
            quote(&node)?,
            quote(&entrypoint)?
        ),
    )?;
    fs::set_permissions(prefix.join("bin/pi"), fs::Permissions::from_mode(0o755))?;
    let assessments = [(package,version),("pi-fixture-dependency","1.0.0")].iter().map(|(name,version)| serde_json::json!({"name":name,"version":version,"source":{"kind":"osv","ecosystem":"npm"},"findings":[]})).collect::<Vec<_>>();
    let receipt = serde_json::json!({"schema_version":2,"package":format!("{package}@{version}"),"lock_sha256":hex::encode(Sha256::digest(&lock_bytes)),
        "node_version":node_version,"node_path":node,"node_root":node_root,"runtime_content_sha256":runtime_content_sha256,"reviewed_at":jiff::Timestamp::now(),
        "review_id":null,"risk_accepted":false,"coverage":"assessed","security_overrides":[],"lifecycle_scripts_ran":false,"npm_signatures_verified":true,"assessments":assessments});
    fs::write(
        prefix.join(".omg-npm-advisory-review.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(())
}

impl TestProject {
    /// Successful behavioral receipts require observed cleanup, not silent Drop.
    pub fn close_checked(self) {
        for directory in [
            self.dir,
            self.home_dir,
            self.data_dir,
            self.config_dir,
            self.pacman_root,
        ] {
            let path = directory.path().to_path_buf();
            directory.close().expect("Failed to clean contract fixture");
            assert!(
                !path.exists(),
                "Contract fixture survived cleanup: {}",
                path.display()
            );
        }
    }

    pub fn new() -> Self {
        init_test_env();
        Self {
            dir: TempDir::new().expect("Failed to create temp dir"),
            home_dir: TempDir::new().expect("Failed to create isolated home"),
            data_dir: TempDir::new().expect("Failed to create data dir"),
            config_dir: TempDir::new().expect("Failed to create config dir"),
            pacman_root: TempDir::new().expect("Failed to create pacman root"),
            config: TestConfig::default(),
        }
    }

    pub fn for_distro(distro: &str) -> Self {
        let mut project = Self::new();
        project.config.target_distro = Some(distro.to_string());
        project
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn distro(&self) -> &str {
        self.config.target_distro.as_deref().unwrap_or("arch")
    }

    fn utf8_path(path: &Path) -> &str {
        path.to_str()
            .expect("invariant: test temporary paths must be valid UTF-8")
    }

    pub fn run(&self, args: &[&str]) -> CommandResult {
        self.run_with_env(args, &[])
    }

    pub fn run_with_env(&self, args: &[&str], env_vars: &[(&str, &str)]) -> CommandResult {
        let data_dir = Self::utf8_path(self.data_dir.path());
        let config_dir = Self::utf8_path(self.config_dir.path());
        let pacman_root = Self::utf8_path(self.pacman_root.path());
        let cache_dir = self.data_dir.path().join("cache");
        let cache_dir = Self::utf8_path(&cache_dir);
        let mut vars = env_vars.to_vec();
        if !vars.iter().any(|(k, _)| *k == "OMG_DATA_DIR") {
            vars.push(("OMG_DATA_DIR", data_dir));
        }
        if !vars.iter().any(|(k, _)| *k == "OMG_CONFIG_DIR") {
            vars.push(("OMG_CONFIG_DIR", config_dir));
        }
        if !vars.iter().any(|(k, _)| *k == "OMG_CACHE_DIR") {
            vars.push(("OMG_CACHE_DIR", cache_dir));
        }
        if !vars.iter().any(|(k, _)| *k == "OMG_PACMAN_ROOT") {
            vars.push(("OMG_PACMAN_ROOT", pacman_root));
        }
        if !vars.iter().any(|(k, _)| *k == "OMG_TEST_DISTRO") {
            vars.push(("OMG_TEST_DISTRO", self.distro()));
        }
        run_omg_with_home(args, Some(self.path()), &vars, self.home_dir.path())
    }

    /// Preserve the coverage14 why-only entry point.
    #[cfg(feature = "arch")]
    pub fn run_native_arch_why(&self, args: &[&str]) -> CommandResult {
        assert_eq!(args.first().copied(), Some("why"));
        self.run_native_arch_dependency_report(args)
    }

    /// Exercise only ordinary Arch dependency reports against prepared private data.
    #[cfg(feature = "arch")]
    pub fn run_native_arch_dependency_report(&self, args: &[&str]) -> CommandResult {
        assert!(matches!(
            args,
            ["why" | "blame", _]
                | ["why", _, "--reverse"]
                | ["why", "--reverse", _]
                | ["size", "--tree", _]
        ));
        self.run_native_arch_readonly_report(args, &[])
    }

    /// The five inventory rows use their exact argv, a private home, and a 20s deadline.
    #[cfg(feature = "arch")]
    pub fn run_native_arch_inventory_report(&self, args: &[&str]) -> CommandResult {
        assert!(matches!(
            args,
            ["why" | "blame", "pacman"]
                | ["why", "--reverse", "pacman"]
                | ["size", "--limit", "3"]
                | ["size", "--tree", "pacman"]
        ));
        self.run_native_arch_readonly_report(
            args,
            &[
                ("TERM", "dumb"),
                ("SHELL", "/bin/bash"),
                ("OMG_TEST_COMMAND_TIMEOUT_SECS", "20"),
            ],
        )
    }

    #[cfg(feature = "arch")]
    pub fn run_native_arch_daemon_query(&self, socket: &Path, args: &[&str]) -> CommandResult {
        assert!(matches!(
            args,
            ["status" | "daemon-status" | "oc" | "ec" | "explicit"]
                | ["status", "--fast"]
                | ["status", "--fast", "--json"]
                | ["info", "--", _]
                | ["--json", "info", _]
                | ["search", _, "--no-aur", "--limit", _]
        ));
        self.run_native_arch_readonly_report(
            args,
            &[
                ("OMG_DISABLE_DAEMON", "0"),
                ("OMG_SOCKET_PATH", Self::utf8_path(socket)),
                ("OMG_NO_UPDATE_CHECK", "1"),
                ("OMG_TEST_COMMAND_TIMEOUT_SECS", "10"),
            ],
        )
    }

    #[cfg(feature = "arch")]
    fn run_native_arch_readonly_report(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> CommandResult {
        assert!(native_arch_fixture_available());
        let root = self.pacman_root.path();
        let db = root.join("var/lib/pacman");
        let local = db.join("local");
        let sync = db.join("sync");
        let cache = root.join("var/cache/pacman/pkg");
        let cache_root = root.join("var/cache/pacman");
        let conf = root.join("etc/pacman.conf");
        let mirrorlist = root.join("etc/pacman.d/mirrorlist");
        assert_eq!(fs::read(local.join("ALPM_DB_VERSION")).unwrap(), b"9\n");
        for path in [
            root,
            db.as_path(),
            local.as_path(),
            sync.as_path(),
            cache.as_path(),
            cache_root.as_path(),
        ] {
            assert!(path.is_absolute() && path.is_dir());
        }
        assert!(conf.is_file() && mirrorlist.is_file());
        let omg_cache = self.data_dir.path().join("cache");
        let daemon_data = self.data_dir.path().join("daemon");
        let socket = self.home_dir.path().join(".run/omg.sock");
        let mut vars = vec![
            ("OMG_DATA_DIR", Self::utf8_path(self.data_dir.path())),
            ("OMG_CONFIG_DIR", Self::utf8_path(self.config_dir.path())),
            ("OMG_CACHE_DIR", Self::utf8_path(&omg_cache)),
            ("OMG_DAEMON_DATA_DIR", Self::utf8_path(&daemon_data)),
            ("OMG_SOCKET_PATH", Self::utf8_path(&socket)),
            ("OMG_PACMAN_ROOT", Self::utf8_path(root)),
            ("OMG_PACMAN_DB_DIR", Self::utf8_path(&db)),
            ("OMG_PACMAN_LOCAL_DIR", Self::utf8_path(&local)),
            ("OMG_PACMAN_SYNC_DIR", Self::utf8_path(&sync)),
            ("OMG_PACMAN_CONF", Self::utf8_path(&conf)),
            ("OMG_PACMAN_CACHE_DIR", Self::utf8_path(&cache)),
            ("OMG_PACMAN_CACHE_ROOT_DIR", Self::utf8_path(&cache_root)),
            ("OMG_PACMAN_MIRRORLIST", Self::utf8_path(&mirrorlist)),
            ("NO_COLOR", "1"),
        ];
        vars.extend_from_slice(extra_env);
        run_omg_with_home_without_env(
            args,
            Some(self.path()),
            &vars,
            self.home_dir.path(),
            &[
                "OMG_TEST_MODE",
                "OMG_TEST_DISTRO",
                "OMG_NATIVE_TEST_DATA_DIR",
                "SUDO_USER",
                "SUDO_HOME",
                "DOAS_USER",
            ],
        )
    }

    pub fn mock_install(&self, package: &str, version: &str) -> Result<()> {
        update_mock_state(self.data_dir.path(), self.distro(), package, version, true)
    }

    pub fn mock_available(&self, package: &str, version: &str) -> Result<()> {
        update_mock_state(self.data_dir.path(), self.distro(), package, version, false)
    }

    /// Create a file in the project
    pub fn create_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path().join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }

    /// Create a directory in the project
    pub fn create_dir(&self, name: &str) -> PathBuf {
        let path = self.path().join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// Read a file from the project
    pub fn read_file(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.path().join(name)).ok()
    }

    /// Check if a file exists
    pub fn file_exists(&self, name: &str) -> bool {
        self.path().join(name).exists()
    }

    // Project templates

    pub fn with_node_project(&self) -> &Self {
        self.create_file(".nvmrc", "20.10.0");
        self.create_file(
            "package.json",
            r#"{"name": "test", "engines": {"node": ">=18.0.0"}}"#,
        );
        self
    }

    pub fn with_python_project(&self) -> &Self {
        self.create_file(".python-version", "3.11.0");
        self.create_file("requirements.txt", "requests==2.31.0\npytest==7.4.0");
        self
    }

    pub fn with_tool_versions(&self, versions: &[(&str, &str)]) -> &Self {
        let content: String = versions
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join("\n");
        self.create_file(".tool-versions", &content);
        self
    }

    pub fn with_omg_lock(&self, content: &str) -> &Self {
        self.create_file("omg.lock", content);
        self
    }

    pub fn with_security_policy(&self, policy: &str) -> &Self {
        // `SecurityPolicy::load_default` reads `paths::config_dir()` (i.e.
        // `$OMG_CONFIG_DIR` verbatim, which already ends in `omg`) plus
        // `policy.toml`. Writing to a nested `omg/` subdirectory would place
        // the file where the app never looks, so every policy test would
        // silently run against the built-in default.
        let path = self.config_dir.path().join("policy.toml");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, policy).unwrap();
        self
    }
}

impl Default for TestProject {
    fn default() -> Self {
        Self::new()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// PACKAGE MANAGER DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

/// Detect the current distro's package manager
fn detect_package_manager() -> Option<&'static str> {
    if Path::new("/usr/bin/pacman").exists() {
        Some("pacman")
    } else if Path::new("/usr/bin/apt").exists() {
        Some("apt")
    } else if Path::new("/usr/bin/dnf").exists() {
        Some("dnf")
    } else {
        None
    }
}

/// Check if a package is installed (distro-agnostic)
pub fn is_package_installed(name: &str) -> bool {
    match detect_package_manager() {
        Some("pacman") => run_shell(&format!("pacman -Q {name} 2>/dev/null")).success,
        Some("apt") => run_shell(&format!("dpkg -l {name} 2>/dev/null | grep -q '^ii'")).success,
        _ => false,
    }
}

fn update_mock_state(
    data_dir: &Path,
    distro: &str,
    package: &str,
    version: &str,
    is_install: bool,
) -> Result<()> {
    let package_manager =
        omg_lib::package_managers::mock::MockPackageManager::new_in(distro, data_dir);
    if is_install {
        package_manager.set_installed_version(package, version)
    } else {
        package_manager.set_available_version(package, version)
    }
}

// ===========================================================================
// SKIP REPORTING
// ===========================================================================

/// Record and announce a runtime skip with its reason. Prefer
/// `#[ignore = "reason"]` for statically-known skips; use this only for
/// conditions discoverable at runtime.
pub fn report_skip(reason: &str) {
    eprintln!("[omg-skip] {reason}");
}

// ═══════════════════════════════════════════════════════════════════════════════
// TEST MACROS
// ═══════════════════════════════════════════════════════════════════════════════

/// Require system tests to be enabled
#[macro_export]
macro_rules! require_system_tests {
    () => {
        let config = $crate::common::TestConfig::default();
        if config.skip_if_no_system(module_path!()) {
            $crate::common::report_skip("system tests disabled (set OMG_RUN_SYSTEM_TESTS=1)");
            return;
        }
    };
}

/// Require network tests to be enabled
#[macro_export]
macro_rules! require_network_tests {
    () => {
        let config = $crate::common::TestConfig::default();
        if config.skip_if_no_network(module_path!()) {
            $crate::common::report_skip("network tests disabled (set OMG_RUN_NETWORK_TESTS=1)");
            return;
        }
    };
}

/// Require destructive tests to be enabled
#[macro_export]
macro_rules! require_destructive_tests {
    () => {
        let config = $crate::common::TestConfig::default();
        if config.skip_if_no_destructive(module_path!()) {
            $crate::common::report_skip(
                "destructive tests disabled (set OMG_RUN_DESTRUCTIVE_TESTS=1)",
            );
            return;
        }
    };
}

/// Require Arch Linux
#[macro_export]
macro_rules! require_arch {
    () => {
        let config = $crate::common::TestConfig::default();
        if !config.is_arch() {
            $crate::common::report_skip("requires Arch Linux");
            return;
        }
    };
}

/// Require Debian
#[macro_export]
macro_rules! require_debian {
    () => {
        let config = $crate::common::TestConfig::default();
        if !config.is_debian() {
            $crate::common::report_skip("requires Debian");
            return;
        }
    };
}

/// Require Ubuntu
#[macro_export]
macro_rules! require_ubuntu {
    () => {
        let config = $crate::common::TestConfig::default();
        if !config.is_ubuntu() {
            $crate::common::report_skip("requires Ubuntu");
            return;
        }
    };
}

/// Exact status expected from a fresh, empty, unscanned daemon fixture.
#[cfg(unix)]
pub fn assert_empty_daemon_status(response: omg_lib::daemon::protocol::Response, expected_id: u64) {
    use omg_lib::daemon::protocol::{Response, ResponseResult};
    match response {
        Response::Success {
            id,
            result: ResponseResult::Status(status),
        } => {
            assert_eq!(id, expected_id);
            assert_eq!(
                (
                    status.total_packages,
                    status.explicit_packages,
                    status.orphan_packages,
                    status.updates_available
                ),
                (0, 0, 0, 0)
            );
            assert!(!status.vulnerabilities_scanned);
            assert_eq!(status.scanned_vulnerability_summary(), None);
            assert!(status.runtime_versions.is_empty());
        }
        other => panic!("empty isolated status returned {other:?}"),
    }
}

/// Isolated daemon state for handler-level tests: temp dirs, mock Arch
/// backend, empty index. Shared so cache, concurrency, and IPC fixtures
/// cannot drift apart.
#[cfg(unix)]
pub struct DaemonTestFixture {
    _temp_dir: TempDir,
    pub state: std::sync::Arc<omg_lib::daemon::handlers::DaemonState>,
}

#[cfg(unix)]
impl DaemonTestFixture {
    pub fn new() -> Result<Self> {
        let temp_dir = TempDir::new()?;
        let data_dir = temp_dir.path().join("data");
        let package_manager = std::sync::Arc::new(
            omg_lib::package_managers::mock::MockPackageManager::new_in("arch", &data_dir),
        );
        let state = std::sync::Arc::new(omg_lib::daemon::handlers::DaemonState::new_isolated(
            &data_dir,
            omg_lib::daemon::index::PackageIndex::empty(),
            package_manager,
        )?);
        Ok(Self {
            _temp_dir: temp_dir,
            state,
        })
    }

    pub async fn send_request(
        &self,
        request: omg_lib::daemon::protocol::Request,
    ) -> omg_lib::daemon::protocol::Response {
        omg_lib::daemon::handlers::handle_request(std::sync::Arc::clone(&self.state), request).await
    }
}

#[cfg(test)]
mod tests {
    use super::command_timeout;
    use std::time::Duration;

    #[test]
    fn explicit_timeout_overrides_inherited_timeout() {
        if super::isolated_fixture::run_isolated_test(
            "common::tests::explicit_timeout_overrides_inherited_timeout",
        ) {
            return;
        }
        temp_env::with_var("OMG_TEST_COMMAND_TIMEOUT_SECS", Some("7"), || {
            let timeout = command_timeout(&[("OMG_TEST_COMMAND_TIMEOUT_SECS", "2")]);
            assert_eq!(timeout, Duration::from_secs(2));
            assert_eq!(command_timeout(&[]), Duration::from_secs(7));
        });
    }
}
