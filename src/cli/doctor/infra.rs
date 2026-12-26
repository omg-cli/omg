//! Backend-specific package manager infrastructure checks for `omg doctor`.

use anyhow::{Context, Result};
use tokio::time::Duration;

use crate::cli::style;

/// Check content from one bounded, read-only snapshot per native input.
pub(super) fn check_debian_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    {
        check_debian_infra_at(
            std::path::Path::new("/var/lib/dpkg/status"),
            std::path::Path::new("/var/lib/apt/lists"),
        )
    }
    #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
    {
        println!(
            "  {} Debian index validation is unavailable in this binary",
            style::error("✗")
        );
        1
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub(super) fn check_debian_infra_at(status: &std::path::Path, lists: &std::path::Path) -> usize {
    let mut issues = 0;
    for (label, path, result) in [
        (
            "dpkg package database",
            status,
            crate::package_managers::debian_db::db::validate_native_status(status),
        ),
        (
            "APT package indexes",
            lists,
            crate::package_managers::debian_db::db::validate_native_packages(lists),
        ),
    ] {
        match result {
            Ok(()) => println!("  {}", style::success(&debian_health_label(label, path))),
            Err(error) => {
                println!(
                    "  {} {label}: {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&format!("{error:#}"))
                );
                issues += 1;
            }
        }
    }
    issues
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub(super) fn debian_health_label(label: &str, path: &std::path::Path) -> String {
    format!(
        "{label} ({})",
        style::sanitize_terminal_text(&path.display().to_string())
    )
}

/// Check the tools and local package database used by the Fedora backend.
/// Repository metadata is irrelevant to this check; it must not refresh repos.
pub(super) async fn check_fedora_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }
    check_fedora_infra_with(
        crate::core::privilege::system_command,
        Duration::from_secs(15),
    )
    .await
}

async fn check_fedora_infra_with(
    resolve: impl Fn(&str) -> Result<std::process::Command>,
    deadline: Duration,
) -> usize {
    let mut issues = 0;
    let dnf = match resolve("dnf") {
        Ok(command) => Some(command),
        Err(error) => {
            println!(
                "  {} DNF backend unavailable: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            );
            issues += 1;
            None
        }
    };
    let rpm = match resolve("rpm") {
        Ok(command) => Some(command),
        Err(error) => {
            println!(
                "  {} RPM backend unavailable: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            );
            issues += 1;
            None
        }
    };
    if let Some(command) = rpm {
        issues += check_fedora_installed_db(command, deadline).await;
    }
    if let Some(command) = dnf {
        issues += check_fedora_package_db(command, deadline).await;
    }
    issues
}

/// `dnf check` accepts an empty RPM database as consistent. Require RPM to
/// enumerate at least one installed package as a separate read-only check.
pub(super) async fn check_fedora_installed_db(
    command: std::process::Command,
    deadline: Duration,
) -> usize {
    let mut command = tokio::process::Command::from(command);
    // RPM loads per-user macros from HOME, which can redirect _dbpath away
    // from the system database. system_command also removes XDG_CONFIG_HOME.
    command.env("HOME", "/").arg("-qa");
    match bounded_command_probe(command, deadline, "RPM installed package query").await {
        Ok(output)
            if output.status.success() && !output.stdout.iter().all(u8::is_ascii_whitespace) =>
        {
            println!(
                "  {}",
                style::success("RPM installed package database nonempty")
            );
            0
        }
        Ok(output) if output.status.success() => {
            println!(
                "  {} RPM installed package database is empty",
                style::error("✗")
            );
            1
        }
        Ok(output) => {
            println!(
                "  {} RPM installed package query failed ({})",
                style::error("✗"),
                output.status
            );
            1
        }
        Err(error) => {
            println!(
                "  {} {}",
                style::error("✗"),
                style::sanitize_terminal_text(&format!("{error:#}"))
            );
            1
        }
    }
}

pub(super) async fn check_fedora_package_db(
    command: std::process::Command,
    deadline: Duration,
) -> usize {
    match fedora_package_db_output(command, deadline).await {
        Ok(output) if output.status.success() => {
            println!("  {}", style::success("DNF local package database healthy"));
            0
        }
        Ok(output) => {
            println!(
                "  {} DNF local package database check failed ({})",
                style::error("✗"),
                output.status
            );
            for detail in dnf_check_details(&output.stdout, &output.stderr) {
                println!("    {detail}");
            }
            1
        }
        Err(error) => {
            println!(
                "  {} {}",
                style::error("✗"),
                style::sanitize_terminal_text(&format!("{error:#}"))
            );
            1
        }
    }
}

pub(super) async fn fedora_package_db_output(
    command: std::process::Command,
    deadline: Duration,
) -> Result<std::process::Output> {
    // DNF5 checks the local RPM database without loading available repos, and
    // rejects a repo-disable glob when there are no configured repos.
    let dnf5 = command.get_program().to_string_lossy().ends_with("dnf5");
    let mut scratch = tempfile::Builder::new();
    scratch.prefix("omg-doctor-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        scratch.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let scratch = scratch
        .tempdir()
        .context("Could not prepare isolated DNF check state")?;
    let mut command = tokio::process::Command::from(command);
    // Match the system RPM inventory probe. DNF5 still needs writable XDG
    // state with HOME set to /, even when no repositories are loaded.
    command
        .env("HOME", "/")
        .env_remove("XDG_CONFIG_HOME")
        .env("XDG_STATE_HOME", scratch.path().join("state"))
        .env("XDG_CACHE_HOME", scratch.path().join("cache"))
        .arg("--cacheonly");
    if !dnf5 {
        command.arg("--disablerepo=*");
    }
    command.arg("check");
    bounded_command_probe(command, deadline, "DNF local package database check").await
}

async fn bounded_command_probe(
    mut command: tokio::process::Command,
    deadline: Duration,
    probe: &str,
) -> Result<std::process::Output> {
    use std::process::{Output, Stdio};
    use tokio::io::{AsyncRead, AsyncReadExt as _};

    const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
    async fn read_output(pipe: impl AsyncRead + Unpin, probe: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        pipe.take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .await
            .with_context(|| format!("{probe} failed"))?;
        anyhow::ensure!(
            bytes.len() as u64 <= OUTPUT_LIMIT,
            "{probe} output exceeds {OUTPUT_LIMIT} bytes"
        );
        Ok(bytes)
    }

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("{probe} failed"))?;
    let result = tokio::time::timeout(deadline, async {
        let stdout = child
            .stdout
            .take()
            .context("Package probe stdout missing")?;
        let stderr = child
            .stderr
            .take()
            .context("Package probe stderr missing")?;
        let (status, stdout, stderr) = tokio::try_join!(
            async {
                child
                    .wait()
                    .await
                    .with_context(|| format!("{probe} failed"))
            },
            read_output(stdout, probe),
            read_output(stderr, probe),
        )?;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    })
    .await
    .with_context(|| format!("{probe} timed out"))
    .and_then(std::convert::identity);
    if result.is_err() {
        let _ = child.start_kill();
        // Best-effort reap without masking the original timeout or limit error.
        let _ = child.wait().await;
    }
    result
}

pub(super) fn dnf_check_details(stdout: &[u8], stderr: &[u8]) -> Vec<String> {
    // DNF5 prints the summary on stderr and package identities and problems
    // on stdout. Keep enough detail for one package without flooding Doctor.
    let mut details = Vec::new();
    for (bytes, limit) in [(stderr, 1), (stdout, 2)] {
        let text = String::from_utf8_lossy(bytes);
        for line in text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(limit)
        {
            details.push(super::truncate_diagnostic_chars(
                &style::sanitize_terminal_diagnostic(line),
            ));
        }
    }
    details
}

/// Check the same Homebrew installation that the package backend reads and
/// executes. A working `brew` elsewhere on PATH cannot validate that backend.
#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) async fn check_macos_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }

    let manager = crate::package_managers::homebrew::HomebrewPackageManager::new();
    let caskroom = manager.caskroom();
    let brew = manager.brew_executable();
    check_homebrew_paths(
        &brew,
        [
            ("--prefix", manager.prefix()),
            ("--cellar", manager.cellar()),
            ("--caskroom", &caskroom),
        ],
    )
    .await
}

#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) async fn check_homebrew_paths(
    brew: &std::path::Path,
    expected: [(&str, &std::path::Path); 3],
) -> usize {
    if !tokio::fs::metadata(brew)
        .await
        .is_ok_and(|meta| meta.is_file())
    {
        println!(
            "  {} Homebrew executable missing ({})",
            style::error("✗"),
            style::sanitize_terminal_text(&brew.display().to_string())
        );
        return 1;
    }

    let mut issues = 0;
    for (option, path) in expected {
        let safe_path = style::sanitize_terminal_text(&path.display().to_string());
        match query_homebrew_path(brew, option, Duration::from_secs(5)).await {
            Ok(actual) if actual == path => {
                if option != "--prefix" {
                    match tokio::fs::read_dir(path).await {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            println!(
                                "  {} Homebrew {option} inventory cannot be read: {}",
                                style::error("✗"),
                                style::sanitize_terminal_text(&error.to_string())
                            );
                            issues += 1;
                            continue;
                        }
                    }
                }
                println!(
                    "  {} Homebrew {option} matches backend ({safe_path})",
                    style::success("✓"),
                );
            }
            Ok(actual) => {
                println!(
                    "  {} Homebrew {option} differs from backend: brew={}, omg={safe_path}",
                    style::error("✗"),
                    super::truncate_sanitized(&actual.display().to_string()),
                );
                issues += 1;
            }
            Err(error) => {
                println!(
                    "  {} Homebrew {option} failed: {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&error.to_string())
                );
                issues += 1;
            }
        }
    }
    issues
}

#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) async fn query_homebrew_path(
    brew: &std::path::Path,
    option: &str,
    deadline: Duration,
) -> Result<std::path::PathBuf> {
    use anyhow::{bail, ensure};

    let mut command = tokio::process::Command::new(brew);
    command.arg(option);
    let output = bounded_command_probe(command, deadline, option).await?;
    if !output.status.success() {
        let detail = super::truncate_sanitized(&String::from_utf8_lossy(&output.stderr));
        bail!("exit {}: {detail}", output.status);
    }
    let value = String::from_utf8(output.stdout).context("Homebrew path was not UTF-8")?;
    let value = value.strip_suffix('\n').unwrap_or(&value);
    ensure!(
        !value.is_empty()
            && !value.chars().any(|ch| matches!(ch, '\n' | '\r'))
            && value.starts_with('/'),
        "Homebrew returned an invalid path"
    );
    Ok(std::path::PathBuf::from(value))
}

/// Check the Arch Linux infrastructure the ALPM backend depends on:
/// the pacman configuration file (`/etc/pacman.conf`) and the ALPM local
/// package database directory (`/var/lib/pacman/local`).
#[cfg(feature = "arch")]
pub(super) async fn check_arch_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }
    check_arch_infra_at(
        &crate::core::paths::pacman_conf_path(),
        crate::core::paths::pacman_local_dir_result(),
        crate::package_managers::pacman_db::check_native_local_db_health,
    )
    .await
}

#[cfg(feature = "arch")]
async fn check_arch_infra_at(
    conf_path: &std::path::Path,
    local_dir_result: Result<std::path::PathBuf>,
    check_health: impl AsyncFnOnce(
        &std::path::Path,
    )
        -> Result<crate::package_managers::pacman_db::NativeLocalDbHealth>,
) -> usize {
    let mut issues = 0;

    let safe_conf_path = style::sanitize_terminal_text(&conf_path.display().to_string());
    let conf_path_owned = conf_path.to_path_buf();
    let parsed_config = tokio::task::spawn_blocking(move || {
        crate::core::pacman_conf::PacmanConfig::parse(&conf_path_owned)
    })
    .await;
    let (config_issues, db_path) = handle_pacman_config_result(&safe_conf_path, parsed_config);
    issues += config_issues;

    let local_dir = match local_dir_result {
        Ok(path) => path,
        Err(error) => {
            println!(
                "  {} ALPM local package database path unavailable: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            );
            return issues + 1 + check_pacman_lock_async(db_path).await;
        }
    };
    let safe_local_dir = style::sanitize_terminal_text(&local_dir.display().to_string());
    if tokio::fs::metadata(&local_dir)
        .await
        .is_ok_and(|meta| meta.is_dir())
    {
        let health = check_health(&local_dir).await;
        issues += alpm_health_issue_count(&health);
        match health {
            Ok(observed) => {
                let packages = observed.packages;
                match &observed.native {
                    Ok(()) => {
                        println!(
                            "  {} ALPM local package database ({safe_local_dir}, {packages} packages verified), dependencies/conflicts/ownership verified",
                            style::success("✓"),
                        );
                    }
                    Err(error) => {
                        println!(
                            "  {} ALPM native database check failed ({safe_local_dir}): {}",
                            style::error("✗"),
                            style::sanitize_terminal_text(&error.to_string())
                        );
                        for entry in &observed.missing {
                            println!(
                                "  {} ALPM dependency unsatisfied: {} requires {}",
                                style::error("✗"),
                                style::sanitize_terminal_text(&entry.package),
                                style::sanitize_terminal_text(&entry.dependency)
                            );
                        }
                        if !observed.missing.is_empty() {
                            println!(
                                "  {} ALPM local package database inconsistent: {} unmet dependencies across {packages} packages ({safe_local_dir})",
                                style::error("✗"),
                                observed.missing.len(),
                            );
                        }
                    }
                }
            }
            Err(error) => println!(
                "  {} ALPM local package database inconsistent ({safe_local_dir}): {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            ),
        }
    } else {
        println!(
            "  {} ALPM local package database missing ({safe_local_dir})",
            style::error("✗"),
        );
        issues += 1;
    }

    issues += check_pacman_lock_async(db_path).await;

    issues
}

#[cfg(feature = "arch")]
fn handle_pacman_config_result(
    safe_conf_path: &str,
    parsed_config: std::result::Result<
        Result<crate::core::pacman_conf::PacmanConfig>,
        tokio::task::JoinError,
    >,
) -> (usize, Option<String>) {
    match parsed_config {
        Ok(Ok(config)) => {
            println!(
                "  {} pacman configuration ({safe_conf_path}, {} repos configured)",
                style::success("✓"),
                config.repos.len()
            );
            (0, config.db_path)
        }
        Ok(Err(e))
            if e.root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            println!(
                "  {} pacman configuration missing ({safe_conf_path})",
                style::error("✗"),
            );
            (1, None)
        }
        Ok(Err(e)) => {
            println!(
                "  {} invalid pacman configuration ({safe_conf_path}): {}",
                style::error("✗"),
                style::sanitize_terminal_text(&e.to_string())
            );
            (1, None)
        }
        Err(e) => {
            println!(
                "  {} failed to read pacman configuration ({safe_conf_path}): {}",
                style::error("✗"),
                style::sanitize_terminal_text(&e.to_string())
            );
            (1, None)
        }
    }
}

#[cfg(feature = "arch")]
async fn check_pacman_lock_async(db_path: Option<String>) -> usize {
    handle_pacman_lock_join(
        tokio::task::spawn_blocking(move || check_pacman_lock(db_path.as_deref())).await,
    )
}

#[cfg(feature = "arch")]
fn handle_pacman_lock_join(result: std::result::Result<usize, tokio::task::JoinError>) -> usize {
    match result {
        Ok(issues) => issues,
        Err(error) => {
            println!(
                "  {} Database lock check failed: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            );
            1
        }
    }
}

#[cfg(feature = "arch")]
pub(super) fn alpm_health_issue_count(
    health: &Result<crate::package_managers::pacman_db::NativeLocalDbHealth>,
) -> usize {
    // Parser errors stay fatal. Pacman's -Dk is the graph health authority.
    usize::from(!matches!(health, Ok(observed) if observed.native.is_ok()))
}

#[cfg(not(feature = "arch"))]
pub(super) fn check_arch_infra() -> std::future::Ready<usize> {
    std::future::ready(0)
}

/// Process names recognized by the ALPM lock diagnostic.
#[cfg(feature = "arch")]
const DB_LOCK_HOLDERS: &[&str] = &["pacman", "yay", "paru", "pikaur", "omg"];

/// Whether any package-manager process is currently running, by binary
/// name. Shared by the lock check and its test so both agree on liveness.
///
/// The calling process is excluded by PID: without this, `omg doctor`
/// (comm `omg`) always matches itself and a stale lock is misreported as
/// held by a running manager.
#[cfg(feature = "arch")]
pub(super) fn package_manager_running() -> std::io::Result<bool> {
    any_manager_running(std::path::Path::new("/proc"), std::process::id())
}

/// Testable core of [`package_manager_running`]: scan `proc_root` for
/// [`DB_LOCK_HOLDERS`] entries other than `self_pid`.
#[cfg(feature = "arch")]
pub(super) fn any_manager_running(
    proc_root: &std::path::Path,
    self_pid: u32,
) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        match std::fs::read(entry.path().join("comm")) {
            Ok(comm) => {
                // Linux comm names are bytes. Only the final newline is added by procfs.
                let name = comm.strip_suffix(b"\n").unwrap_or(&comm);
                if DB_LOCK_HOLDERS
                    .iter()
                    .any(|holder| holder.as_bytes() == name)
                {
                    return Ok(true);
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(nix::libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Report the lock and any visible package-manager activity.
#[cfg(feature = "arch")]
pub(super) fn check_pacman_lock(db_path: Option<&str>) -> usize {
    check_pacman_lock_with(db_path, package_manager_running)
}

#[cfg(feature = "arch")]
pub(super) fn check_pacman_lock_with(
    db_path: Option<&str>,
    manager_running: impl FnOnce() -> std::io::Result<bool>,
) -> usize {
    let lock = std::path::Path::new(db_path.unwrap_or("/var/lib/pacman")).join("db.lck");
    let (issue, icon, detail) = match std::fs::symlink_metadata(&lock) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => (
            true,
            style::error("✗"),
            format!("Cannot inspect database lock: {error}"),
        ),
        Ok(metadata) if !metadata.is_file() => (
            true,
            style::error("✗"),
            "Database lock is not a regular file".to_owned(),
        ),
        Ok(_) => match manager_running() {
            Ok(true) => (
                false,
                style::info("ℹ"),
                "Database lock present while a package manager is running".to_owned(),
            ),
            Ok(false) => (
                true,
                style::error("✗"),
                "Database lock owner could not be verified. No recognized package manager was visible.".to_owned(),
            ),
            Err(error) => (
                true,
                style::error("✗"),
                format!("Database lock owner could not be verified. Process scan unavailable: {error}"),
            ),
        },
    };
    println!(
        "  {icon} {} ({})",
        style::sanitize_terminal_text(&detail),
        style::sanitize_terminal_text(&lock.display().to_string())
    );
    usize::from(issue)
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
    #[test]
    #[serial_test::serial]
    fn debian_infra_reports_unavailable_without_debian_feature() {
        temp_env::with_var("OMG_TEST_MODE", None::<&str>, || {
            assert_eq!(check_debian_infra(), 1);
        });
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fedora_infra_test_mode_and_injected_commands() {
        assert_eq!(
            temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                futures::executor::block_on(check_fedora_infra())
            }),
            0
        );
        assert_eq!(
            check_fedora_infra_with(
                |cmd| Err(anyhow::anyhow!("missing {cmd}")),
                Duration::from_secs(2)
            )
            .await,
            2
        );
        #[cfg(unix)]
        {
            let issues = check_fedora_infra_with(
                |cmd| {
                    if cmd == "rpm" {
                        let mut c = std::process::Command::new("/bin/sh");
                        c.args(["-c", "printf 'bash\\n'"]);
                        Ok(c)
                    } else {
                        let mut c = std::process::Command::new("/bin/sh");
                        c.args(["-c", "exit 0"]);
                        Ok(c)
                    }
                },
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(issues, 0);
        }
    }

    #[cfg(feature = "arch")]
    #[tokio::test]
    #[serial_test::serial]
    async fn arch_infra_covers_all_config_and_db_health_branches() {
        use crate::package_managers::pacman_db::{NativeLocalDbHealth, UnsatisfiedDependency};

        let root = tempfile::tempdir().expect("tempdir");
        let db_dir = root.path().join("db");
        let local_dir = db_dir.join("local");
        std::fs::create_dir_all(&local_dir).expect("create local dir");
        let conf = root.path().join("pacman.conf");
        std::fs::write(
            &conf,
            format!("[options]\nDBPath = {}\n[core]\n", db_dir.display()),
        )
        .expect("write pacman.conf");

        // 1. Valid config + healthy native DB
        let issues = check_arch_infra_at(&conf, Ok(local_dir.clone()), async |_| {
            Ok(NativeLocalDbHealth {
                packages: 3,
                missing: Vec::new(),
                native: Ok(()),
            })
        })
        .await;
        assert_eq!(issues, 0);

        // 2. Valid config + native DB error with missing dependencies
        let issues = check_arch_infra_at(&conf, Ok(local_dir.clone()), async |_| {
            Ok(NativeLocalDbHealth {
                packages: 2,
                missing: vec![UnsatisfiedDependency {
                    package: "foo".to_owned(),
                    dependency: "bar>=1.0".to_owned(),
                }],
                native: Err(anyhow::anyhow!("unmet deps")),
            })
        })
        .await;
        assert_eq!(issues, 1);

        // 3. Valid config + check_health Err
        let issues = check_arch_infra_at(&conf, Ok(local_dir.clone()), async |_| {
            Err(anyhow::anyhow!("corrupt local db"))
        })
        .await;
        assert_eq!(issues, 1);

        // 4. Invalid config (directory path fails PacmanConfig::parse) + local_dir Err
        let issues = check_arch_infra_at(
            root.path(),
            Err(anyhow::anyhow!("bad local path")),
            crate::package_managers::pacman_db::check_native_local_db_health,
        )
        .await;
        assert_eq!(issues, 2);

        // 5. Missing config + missing local_dir
        let missing_conf = root.path().join("missing.conf");
        let missing_local = root.path().join("missing-local");
        let issues = check_arch_infra_at(
            &missing_conf,
            Ok(missing_local),
            crate::package_managers::pacman_db::check_native_local_db_health,
        )
        .await;
        assert_eq!(issues, 2);

        // 6. JoinError branches for config parse and database lock tasks
        let cfg_join_err =
            tokio::task::spawn_blocking(|| -> Result<crate::core::pacman_conf::PacmanConfig> {
                panic!("simulated cfg panic")
            })
            .await;
        assert_eq!(
            handle_pacman_config_result("/etc/pacman.conf", cfg_join_err),
            (1, None)
        );
        let lock_join_err =
            tokio::task::spawn_blocking(|| -> usize { panic!("simulated lock panic") }).await;
        assert_eq!(handle_pacman_lock_join(lock_join_err), 1);
    }
}
