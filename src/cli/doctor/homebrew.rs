use anyhow::{Context, Result};
use tokio::time::Duration;

use crate::cli::style;

/// Check the same Homebrew installation that the package backend reads and
/// executes. A working `brew` elsewhere on PATH cannot validate that backend.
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

pub(super) async fn check_homebrew_paths(
    brew: &std::path::Path,
    expected: [(&str, &std::path::Path); 3],
) -> usize {
    if !brew.is_file() {
        println!(
            "  {} Homebrew executable missing ({})",
            style::error("✗"),
            brew.display()
        );
        return 1;
    }

    let mut issues = 0;
    for (option, path) in expected {
        match query_homebrew_path(brew, option, Duration::from_secs(5)).await {
            Ok(actual) if actual == path => {
                if option != "--prefix" {
                    match std::fs::read_dir(path) {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            println!(
                                "  {} Homebrew {option} inventory cannot be read: {error}",
                                style::error("✗")
                            );
                            issues += 1;
                            continue;
                        }
                    }
                }
                println!(
                    "  {} Homebrew {option} matches backend ({})",
                    style::success("✓"),
                    path.display()
                );
            }
            Ok(actual) => {
                println!(
                    "  {} Homebrew {option} differs from backend: brew={}, omg={}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&actual.display().to_string())
                        .chars()
                        .take(160)
                        .collect::<String>(),
                    path.display()
                );
                issues += 1;
            }
            Err(error) => {
                println!("  {} Homebrew {option} failed: {error}", style::error("✗"));
                issues += 1;
            }
        }
    }
    issues
}

pub(super) async fn query_homebrew_path(
    brew: &std::path::Path,
    option: &str,
    deadline: Duration,
) -> Result<std::path::PathBuf> {
    use anyhow::{bail, ensure};

    let mut command = tokio::process::Command::new(brew);
    command.arg(option).kill_on_drop(true);
    let output = tokio::time::timeout(deadline, command.output())
        .await
        .with_context(|| format!("{option} timed out after {deadline:?}"))?
        .with_context(|| format!("could not execute {option}"))?;
    if !output.status.success() {
        let detail = style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
        let detail: String = detail.chars().take(160).collect();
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
