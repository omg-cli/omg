//! Discover project tasks and dispatch them to their selected runner.

mod admission;
mod discovery;
mod environment;
mod parallel;
mod process;
mod runtime;
mod watch;

pub use parallel::run_tasks_parallel;
pub use watch::run_task_watch;

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::Result;
use serde::Deserialize;

use crate::cli::style;
use discovery::detect_js_package_manager;
use process::{execute_native_mise_task, execute_process};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Node,
    Bun,
    Deno,
    Php,
    Rust,
    Make,
    Go,
    Ruby,
    Python,
    Java,
    /// Tasks declared in `mise.toml`/`.mise.toml` `[tasks.*]` (mise parity:
    /// OMG runs them natively instead of shelling out to `mise run`).
    Mise,
}

impl std::fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node => write!(f, "Node.js"),
            Self::Bun => write!(f, "Bun"),
            Self::Deno => write!(f, "Deno"),
            Self::Php => write!(f, "PHP"),
            Self::Rust => write!(f, "Rust"),
            Self::Make => write!(f, "Make"),
            Self::Go => write!(f, "Go"),
            Self::Ruby => write!(f, "Ruby"),
            Self::Python => write!(f, "Python"),
            Self::Java => write!(f, "Java"),
            Self::Mise => write!(f, "mise"),
        }
    }
}

impl Ecosystem {
    const fn priority(&self) -> i32 {
        match self {
            Self::Rust => 100,
            Self::Node | Self::Bun | Self::Deno => 90,
            Self::Python => 80,
            Self::Go => 75,
            Self::Ruby => 70,
            Self::Java => 60,
            Self::Php => 50,
            Self::Mise => 45,
            Self::Make => 40,
        }
    }

    fn matches(&self, name: &str) -> bool {
        let name = name.to_lowercase();
        if self.to_string().to_lowercase() == name || format!("{self:?}").to_lowercase() == name {
            return true;
        }
        matches!(
            (self, name.as_str()),
            (Self::Node, "node" | "nodejs" | "js" | "javascript")
                | (Self::Python, "py" | "python3")
                | (Self::Rust, "rs" | "cargo")
                | (Self::Make, "makefile")
                | (Self::Go, "golang" | "task")
                | (Self::Ruby, "rb" | "rake")
                | (Self::Php, "composer")
        )
    }
}

#[derive(Debug, Clone)]
pub struct Task {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub source: String,
    pub ecosystem: Ecosystem,
}

#[derive(Deserialize, Default)]
pub struct OmgProjectConfig {
    #[serde(default)]
    pub scripts: HashMap<String, String>,
}

pub struct TaskDetector {
    pub current_dir: PathBuf,
    pub config: OmgProjectConfig,
}

pub fn detect_tasks() -> Result<Vec<Task>> {
    let detector = TaskDetector::new(std::env::current_dir()?)?;
    detector.detect()
}

/// Package managers that consume flags meant for the underlying script unless
/// the flags follow a `--` separator.
fn needs_arg_separator(command: &str) -> bool {
    ["npm", "pnpm", "yarn", "composer"]
        .iter()
        .any(|manager| command.eq_ignore_ascii_case(manager))
}

fn validate_task_name(task_name: &str) -> Result<()> {
    if task_name.is_empty()
        || task_name.starts_with('-')
        || task_name
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | ':' | '.'))
    {
        anyhow::bail!("Invalid task name: {task_name}");
    }
    Ok(())
}

/// Execute a task with advanced options.
///
/// With `--using` or `--all`, only detected tasks are eligible.
/// Otherwise, task resolution order:
/// 1. Detected tasks from project manifests (`package.json`, `Cargo.toml`, …).
/// 2. Ordered manifest-driven fallbacks (`make`, `npm run`, `task`, …).
/// 3. As a final resort, `task_name` itself is executed as a command resolved
///    from `PATH`. This passthrough is intentional and bounded: the name was
///    validated against `[A-Za-z0-9._:-]` up front, so `omg run <tool>` behaves
///    like invoking `<tool>` directly.
pub fn run_task_advanced(
    task_name: &str,
    extra_args: &[String],
    using: Option<&str>,
    all: bool,
) -> Result<()> {
    // SECURITY: Validate task name
    validate_task_name(task_name)?;

    let current_dir = std::env::current_dir()?;
    let detector = TaskDetector::new(current_dir.clone())?;
    let matches = detector.resolve(task_name, using, all)?;

    if matches.is_empty() {
        let current_dir = std::env::current_dir()?;

        // Ordered fallback table: (marker_files, command, args_before_task).
        // Reuse the package-manager detector so known and fallback scripts
        // cannot diverge merely because the requested script was not listed.
        let js_package_manager =
            detect_js_package_manager(&current_dir)?.unwrap_or_else(|| "npm".to_string());
        let fallbacks: &[(&[&str], &str, &[&str])] = &[
            (&["Makefile"], "make", &[]),
            (&["package.json"], js_package_manager.as_str(), &["run"]),
            (&["Taskfile.yml", "Taskfile.yaml"], "task", &[]),
            (&["Rakefile"], "rake", &[]),
            (&["Pipfile"], "pipenv", &["run"]),
            (&["deno.json"], "deno", &["task"]),
            (&["composer.json"], "composer", &["run-script"]),
        ];

        for (markers, cmd, prefix_args) in fallbacks {
            if markers.iter().any(|f| current_dir.join(f).exists()) {
                let display_cmd = if prefix_args.is_empty() {
                    format!("{cmd} {task_name}")
                } else {
                    format!("{cmd} {} {task_name}", prefix_args.join(" "))
                };
                println!(
                    "{} Task '{task_name}' not found, trying '{display_cmd}'...",
                    style::caution("→")
                );
                let mut args: Vec<String> = prefix_args
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                args.push(task_name.to_string());
                return execute_process(
                    cmd,
                    &with_arg_separator(cmd, args, extra_args),
                    extra_args,
                    None,
                );
            }
        }

        return execute_process(task_name, &[], extra_args, None);
    }

    for task in matches {
        println!(
            "{} Running task '{}' via {} ({})...",
            style::runtime("OMG"),
            style::package(&task.name),
            style::community(&task.ecosystem.to_string()),
            style::accent(&task.source)
        );

        if task.ecosystem == Ecosystem::Mise {
            execute_native_mise_task(&current_dir, &task.name, extra_args)?;
        } else {
            execute_process(
                &task.command,
                &with_arg_separator(&task.command, task.args, extra_args),
                extra_args,
                None,
            )?;
        }
    }

    Ok(())
}

pub fn run_task(task_name: &str, extra_args: &[String]) -> Result<()> {
    run_task_advanced(task_name, extra_args, None, false)
}

/// Prepend a `--` separator before user extra args for package managers that
/// would otherwise swallow script-intended flags (e.g. `npm run build --minify`
/// is consumed by npm itself).
fn with_arg_separator(
    command: &str,
    mut task_args: Vec<String>,
    extra_args: &[String],
) -> Vec<String> {
    if needs_arg_separator(command) && !extra_args.is_empty() {
        task_args.push("--".to_string());
    }
    task_args
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests;

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod wave3_tests;
