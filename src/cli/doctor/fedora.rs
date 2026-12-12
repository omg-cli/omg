use anyhow::{Context, Result};
use tokio::time::Duration;

use crate::cli::style;

/// Check the tools and local package database used by the Fedora backend.
/// Repository metadata is irrelevant to this check; it must not refresh repos.
pub(super) async fn check_fedora_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }

    let mut issues = 0;
    let dnf = match crate::core::privilege::system_command("dnf") {
        Ok(command) => Some(command),
        Err(error) => {
            println!("  {} DNF backend unavailable: {error}", style::error("✗"));
            issues += 1;
            None
        }
    };
    let rpm = match crate::core::privilege::system_command("rpm") {
        Ok(command) => Some(command),
        Err(error) => {
            println!("  {} RPM backend unavailable: {error}", style::error("✗"));
            issues += 1;
            None
        }
    };
    if let Some(command) = rpm {
        issues += check_fedora_installed_db(command, Duration::from_secs(15)).await;
    }
    if let Some(command) = dnf {
        issues += check_fedora_package_db(command, Duration::from_secs(15)).await;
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
    match fedora_package_probe(command, deadline, "RPM installed package query").await {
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
            println!("  {} {error:#}", style::error("✗"));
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
            println!("  {} {error:#}", style::error("✗"));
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
        .tempdir_in("/tmp")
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
    fedora_package_probe(command, deadline, "DNF local package database check").await
}

async fn fedora_package_probe(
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
        child
            .wait()
            .await
            .with_context(|| format!("Could not reap {probe}"))?;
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
            details.push(
                style::sanitize_terminal_diagnostic(line)
                    .chars()
                    .take(160)
                    .collect(),
            );
        }
    }
    details
}
