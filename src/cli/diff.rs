//! `omg diff` - Compare two environment lock files

use anyhow::Result;
use owo_colors::OwoColorize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::cli::style;
use crate::core::env::fingerprint::EnvironmentState;

/// Compare two environment states
pub async fn run(from: Option<&str>, to: &str) -> Result<()> {
    if let Some(path) = from {
        crate::core::safe_ops::validate_path_syntax(path)?;
    }
    crate::core::safe_ops::validate_path_syntax(to)?;

    println!("{} Environment Comparison\n", style::runtime("OMG"));

    // Load the "from" state (current env or specified file)
    let from_state = if let Some(from_path) = from {
        let safe_from = style::sanitize_terminal_text(from_path);
        println!(
            "  From: {}",
            style::maybe_color(&safe_from, |t| t.cyan().to_string())
        );
        EnvironmentState::load(from_path)?
    } else {
        println!(
            "  From: {} (current)",
            style::maybe_color("live environment", |t| t.cyan().to_string())
        );
        EnvironmentState::capture().await?
    };

    // Load the "to" state
    let safe_to = style::sanitize_terminal_text(to);
    println!(
        "  To:   {}",
        style::maybe_color(&safe_to, |t| t.cyan().to_string())
    );
    let to_state = EnvironmentState::load(to)?;

    println!();

    if from_state.hash == to_state.hash {
        println!(
            "  {} Environments are identical!",
            style::maybe_color("✓", |t| t.green().to_string())
        );
        return Ok(());
    }

    // Compare runtimes
    let runtime_diff = diff_runtimes(&from_state.runtimes, &to_state.runtimes);
    if !runtime_diff.is_empty() {
        println!(
            "  {}",
            style::maybe_color("Runtime differences:", |t| t.bold().to_string())
        );
        for change in &runtime_diff {
            println!("    {change}");
        }
        println!();
    }

    // Compare packages
    let package_diff = diff_packages(&from_state.packages, &to_state.packages);
    if !package_diff.added.is_empty() || !package_diff.removed.is_empty() {
        println!(
            "  {}",
            style::maybe_color("Package differences:", |t| t.bold().to_string())
        );

        if !package_diff.added.is_empty() {
            println!(
                "    {} {} packages added:",
                style::maybe_color("+", |t| t.green().to_string()),
                package_diff.added.len()
            );
            for pkg in package_diff.added.iter().take(10) {
                println!(
                    "      {} {}",
                    style::maybe_color("+", |t| t.green().to_string()),
                    style::sanitize_terminal_text(pkg)
                );
            }
            if package_diff.added.len() > 10 {
                println!("      ... and {} more", package_diff.added.len() - 10);
            }
        }

        if !package_diff.removed.is_empty() {
            println!(
                "    {} {} packages removed:",
                style::maybe_color("-", |t| t.red().to_string()),
                package_diff.removed.len()
            );
            for pkg in package_diff.removed.iter().take(10) {
                println!(
                    "      {} {}",
                    style::maybe_color("-", |t| t.red().to_string()),
                    style::sanitize_terminal_text(pkg)
                );
            }
            if package_diff.removed.len() > 10 {
                println!("      ... and {} more", package_diff.removed.len() - 10);
            }
        }

        println!();
    }

    // Summary
    let total_changes = runtime_diff.len() + package_diff.added.len() + package_diff.removed.len();

    println!(
        "  {}",
        style::maybe_color("Summary:", |t| t.bold().to_string())
    );
    println!(
        "    Runtimes:  {} changes",
        if runtime_diff.is_empty() {
            style::version("0")
        } else {
            style::maybe_color(&runtime_diff.len().to_string(), |t| t.yellow().to_string())
        }
    );
    println!(
        "    Packages:  +{} -{}",
        style::version(&package_diff.added.len().to_string()),
        style::maybe_color(&package_diff.removed.len().to_string(), |t| {
            t.red().to_string()
        })
    );
    println!();

    if total_changes > 0 {
        println!("  {} {}", style::dim("Hint:"), target_lockfile_hint(to));
    }

    Ok(())
}

fn target_lockfile_hint(target: &str) -> String {
    let safe_target = style::sanitize_terminal_text(target);
    format!(
        "Apply the runtime and package changes listed above to match {safe_target}; local lockfiles are comparison inputs, not sync remotes."
    )
}

fn diff_runtimes(from: &BTreeMap<String, String>, to: &BTreeMap<String, String>) -> Vec<String> {
    let mut changes = Vec::new();

    let all_runtimes: BTreeSet<&str> = from.keys().chain(to.keys()).map(String::as_str).collect();

    for runtime in all_runtimes {
        let safe_runtime = style::sanitize_terminal_text(runtime);
        match (from.get(runtime), to.get(runtime)) {
            (Some(from_ver), Some(to_ver)) if from_ver != to_ver => {
                let safe_from = style::sanitize_terminal_text(from_ver);
                let safe_to = style::sanitize_terminal_text(to_ver);
                changes.push(format!(
                    "{} {} → {}",
                    style::path(&safe_runtime),
                    style::dim(&safe_from),
                    style::version(&safe_to)
                ));
            }
            (Some(from_ver), None) => {
                let safe_from = style::sanitize_terminal_text(from_ver);
                changes.push(format!(
                    "{} {} → {}",
                    style::maybe_color("-", |t| t.red().to_string()),
                    safe_runtime,
                    style::dim(&format!("(removed, was {safe_from})"))
                ));
            }
            (None, Some(to_ver)) => {
                let safe_to = style::sanitize_terminal_text(to_ver);
                changes.push(format!(
                    "{} {} {}",
                    style::maybe_color("+", |t| t.green().to_string()),
                    safe_runtime,
                    style::version(&format!("(added @ {safe_to})"))
                ));
            }
            _ => {}
        }
    }

    changes
}

struct PackageDiff {
    added: Vec<String>,
    removed: Vec<String>,
}

fn diff_packages(from: &[String], to: &[String]) -> PackageDiff {
    // Lock files record package names only, so a name-set difference is the
    // entire honest comparison; per-package version changes cannot be derived.
    let from_set: HashSet<&str> = from.iter().map(String::as_str).collect();
    let to_set: HashSet<&str> = to.iter().map(String::as_str).collect();

    let added: Vec<String> = to_set
        .difference(&from_set)
        .map(std::string::ToString::to_string)
        .collect();

    let removed: Vec<String> = from_set
        .difference(&to_set)
        .map(std::string::ToString::to_string)
        .collect();

    let mut added = added;
    let mut removed = removed;
    added.sort_unstable();
    removed.sort_unstable();

    PackageDiff { added, removed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_lockfile_hint_does_not_suggest_remote_sync_command() {
        let hint = target_lockfile_hint("target.lock");
        assert!(!hint.contains("env sync"));
        assert!(hint.contains("target.lock"));
    }

    #[test]
    fn diff_output_is_sorted_for_reproducible_reports() {
        let from = BTreeMap::from([
            ("zsh".to_string(), "5".to_string()),
            ("bash".to_string(), "4".to_string()),
        ]);
        let to = BTreeMap::from([
            ("fish".to_string(), "3".to_string()),
            ("bash".to_string(), "5".to_string()),
        ]);
        assert_eq!(
            diff_runtimes(&from, &to),
            vec![
                "bash 4 → 5".to_string(),
                "+ fish (added @ 3)".to_string(),
                "- zsh → (removed, was 5)".to_string(),
            ]
        );

        let packages = diff_packages(
            &["z".to_string(), "a".to_string()],
            &["c".to_string(), "b".to_string()],
        );
        assert_eq!(packages.added, ["b", "c"]);
        assert_eq!(packages.removed, ["a", "z"]);
    }

    #[test]
    #[serial_test::serial]
    fn diff_runtimes_preserves_name_order_with_color_and_sanitizes_control_chars() {
        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("always"))],
            || {
                let from = BTreeMap::from([
                    ("zsh\x1b[31m".to_string(), "5\u{202e}".to_string()),
                    ("bash".to_string(), "4".to_string()),
                ]);
                let to = BTreeMap::from([
                    ("fish".to_string(), "3\x07".to_string()),
                    ("bash".to_string(), "5".to_string()),
                ]);
                let changes = diff_runtimes(&from, &to);
                assert_eq!(changes.len(), 3);
                assert!(changes[0].contains("bash"));
                assert!(changes[1].contains("fish"));
                assert!(changes[2].contains("zsh"));
                assert!(!changes[1].contains('\x07'));
                assert!(!changes[2].contains('\u{202e}'));
            },
        );
        let hint = target_lockfile_hint("evil\x1b[31m.lock");
        assert!(!hint.contains('\x1b'));
    }

    #[tokio::test]
    async fn run_reports_added_and_removed_packages_from_lockfiles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let from_path = dir.path().join("from.lock");
        let to_path = dir.path().join("to.lock");

        let mut from = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::from([("node".to_string(), "20.0.0".to_string())]),
            packages: (0..11).map(|i| format!("old-pkg-{i}")).collect(),
            timestamp: 1,
            hash: String::new(),
        };
        from.hash = from.calculate_hash();
        from.save(from_path.to_str().expect("utf8 path"))?;

        let mut to = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::from([("node".to_string(), "22.0.0".to_string())]),
            packages: (0..11).map(|i| format!("new-pkg-{i}")).collect(),
            timestamp: 2,
            hash: String::new(),
        };
        to.hash = to.calculate_hash();
        to.save(to_path.to_str().expect("utf8 path"))?;

        run(
            Some(from_path.to_str().expect("utf8 path")),
            to_path.to_str().expect("utf8 path"),
        )
        .await?;
        Ok(())
    }
}
