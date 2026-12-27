//! Workspace management for OMG CLI
//!
//! Enables monorepo support with:
//! - Multi-project management
//! - Shared runtime versions
//! - Parallel task execution with dependency awareness

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::style;

/// Workspace configuration file name
const WORKSPACE_FILE: &str = "omg-workspace.toml";
const MAX_WORKSPACE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;

/// Workspace configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspace {
    /// Workspace name
    pub name: String,
    /// Projects in the workspace
    #[serde(default)]
    pub projects: BTreeMap<String, WorkspaceProject>,
    /// Created timestamp
    pub created_at: String,
}

/// Project within a workspace
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProject {
    /// Path relative to workspace root
    pub path: String,
    /// Project dependencies (other projects it depends on)
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Project-specific commands
    #[serde(default)]
    pub commands: BTreeMap<String, String>,
}

impl Default for Workspace {
    fn default() -> Self {
        Self {
            name: "workspace".to_string(),
            projects: BTreeMap::new(),
            created_at: jiff::Timestamp::now().to_string(),
        }
    }
}

impl Workspace {
    /// Load workspace from file
    pub fn load() -> Result<Self> {
        Self::load_from(Path::new(WORKSPACE_FILE))
    }

    fn load_from(path: &Path) -> Result<Self> {
        let Some(content) = crate::core::env::files::read_optional_utf8(
            path,
            "workspace file",
            MAX_WORKSPACE_FILE_BYTES,
        )
        .context("Failed to read workspace file")?
        else {
            anyhow::bail!("No workspace found. Run 'omg workspace init' first.");
        };

        toml::from_str(&content).context("Failed to parse workspace file")
    }

    /// Save workspace to file
    pub fn save(&self) -> Result<()> {
        let content = toml::to_string_pretty(self).context("Failed to serialize workspace")?;

        crate::core::safe_ops::atomic_write_file_sync(WORKSPACE_FILE, content)
            .context("Failed to write workspace file")
    }

    /// Get topologically sorted projects (respecting dependencies)
    pub fn sorted_projects(&self) -> Result<Vec<String>> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut temp_mark = HashSet::new();

        for name in self.projects.keys() {
            self.visit_project(name, &mut visited, &mut temp_mark, &mut result)?;
        }

        Ok(result)
    }

    fn visit_project<'a>(
        &'a self,
        name: &'a str,
        visited: &mut HashSet<&'a str>,
        temp_mark: &mut HashSet<&'a str>,
        result: &mut Vec<String>,
    ) -> Result<()> {
        if visited.contains(name) {
            return Ok(());
        }
        if !temp_mark.insert(name) {
            anyhow::bail!("Circular dependency detected involving project: {name}");
        }

        // A dependency that isn't a registered project would otherwise appear as a
        // phantom entry in the sorted output and be silently skipped by `run`.
        let Some(project) = self.projects.get(name) else {
            anyhow::bail!(
                "Unknown project '{name}' referenced in depends_on; add it with \
                 'omg workspace add' or fix the reference"
            );
        };
        for dep in &project.depends_on {
            self.visit_project(dep, visited, temp_mark, result)?;
        }

        temp_mark.remove(name);
        visited.insert(name);
        result.push(name.to_string());
        Ok(())
    }
}

/// Initialize a new workspace
pub fn init(name: &str) -> Result<()> {
    // Fail fast before printing any banner so errors aren't buried under it
    if Path::new(WORKSPACE_FILE).exists() {
        anyhow::bail!("Workspace already exists. Delete {WORKSPACE_FILE} to reinitialize.");
    }

    println!(
        "{} Initializing workspace '{}'\n",
        style::header("OMG"),
        style::sanitize_terminal_text(name)
    );

    let workspace = Workspace {
        name: name.to_string(),
        ..Default::default()
    };

    workspace.save()?;

    println!("{} Created {}", style::success("✓"), WORKSPACE_FILE);
    println!();
    println!("{}", style::dim("Next steps:"));
    println!("  • Add projects: omg workspace add ./api");
    println!("  • Run commands: omg workspace run build");

    Ok(())
}

/// Add a project to the workspace
pub fn add(path: &str, name: Option<&str>) -> Result<()> {
    let mut workspace = Workspace::load()?;

    let project_path = PathBuf::from(path);

    // Determine project name
    let project_name = name
        .or_else(|| project_path.file_name().and_then(|name| name.to_str()))
        .unwrap_or("project")
        .to_string();

    if workspace.projects.contains_key(&project_name) {
        anyhow::bail!("Project '{project_name}' already exists in workspace");
    }

    // Detect project type and commands
    let commands = detect_project_commands(&project_path)?;

    let project = WorkspaceProject {
        path: path.to_string(),
        depends_on: Vec::new(),
        commands,
    };

    workspace.projects.insert(project_name.clone(), project);
    workspace.save()?;

    println!(
        "{} Added project '{}' ({})",
        style::success("✓"),
        style::sanitize_terminal_text(&project_name),
        style::sanitize_terminal_text(path)
    );

    Ok(())
}

/// Remove a project from the workspace
pub fn remove(project: &str) -> Result<()> {
    let mut workspace = Workspace::load()?;

    if workspace.projects.remove(project).is_none() {
        anyhow::bail!("Project '{project}' not found in workspace");
    }

    // Remove from dependencies of other projects
    for p in workspace.projects.values_mut() {
        p.depends_on.retain(|d| d != project);
    }

    workspace.save()?;

    println!(
        "{} Removed project '{}'",
        style::success("✓"),
        style::sanitize_terminal_text(project)
    );

    Ok(())
}

/// List all projects in the workspace
pub fn list() -> Result<()> {
    list_workspace(&Workspace::load()?)
}

fn list_workspace(workspace: &Workspace) -> Result<()> {
    println!(
        "{} Workspace: {}\n",
        style::header("OMG"),
        style::sanitize_terminal_text(&workspace.name)
    );

    if workspace.projects.is_empty() {
        println!("  {}", style::dim("No projects in workspace"));
        println!("  Run 'omg workspace add ./path' to add a project");
        return Ok(());
    }

    // Get sorted order
    let sorted = workspace.sorted_projects()?;

    for (i, name) in sorted.iter().enumerate() {
        if let Some(project) = workspace.projects.get(name) {
            let deps = if project.depends_on.is_empty() {
                String::new()
            } else {
                let safe_deps: Vec<String> = project
                    .depends_on
                    .iter()
                    .map(|d| style::sanitize_terminal_text(d))
                    .collect();
                format!(" (depends on: {})", safe_deps.join(", "))
            };

            println!(
                "  {}. {} → {}{}",
                i + 1,
                style::package(&style::sanitize_terminal_text(name)),
                style::dim(&style::sanitize_terminal_text(&project.path)),
                style::dim(&deps)
            );

            // Show available commands
            if !project.commands.is_empty() {
                let cmds: Vec<String> = project
                    .commands
                    .keys()
                    .map(|k| style::sanitize_terminal_text(k))
                    .collect();
                println!("     {} {}", style::dim("commands:"), cmds.join(", "));
            }
        }
    }

    Ok(())
}

/// Run a command across all projects
pub async fn run(
    command: &str,
    args: &[String],
    parallel: bool,
    filter: Option<&str>,
) -> Result<()> {
    let workspace = Workspace::load()?;

    println!(
        "{} Running '{}' across workspace...\n",
        style::header("OMG"),
        style::sanitize_terminal_text(command)
    );

    let projects: Vec<&str> = workspace
        .projects
        .keys()
        .filter(|name| filter.is_none_or(|f| name.contains(f)))
        .map(String::as_str)
        .collect();

    if projects.is_empty() {
        println!("  {}", style::dim("No matching projects"));
        return Ok(());
    }

    let levels = dependency_levels(&workspace, &projects)?;
    run_levels(&workspace, levels, command, args, parallel).await
}

/// Print the outcome summary and fail loudly when anything failed.
///
/// A partial workspace failure must surface as a nonzero exit code so scripts
/// and CI wrapping `omg workspace run` observe it instead of a misleading zero.
fn print_summary(command: &str, success: usize, failed: usize) -> Result<()> {
    println!();
    println!(
        "{} {success} succeeded, {failed} failed",
        if failed == 0 {
            style::success("✓")
        } else {
            style::warning("⚠")
        }
    );

    if failed == 0 {
        Ok(())
    } else {
        anyhow::bail!("{failed} project(s) failed to run '{command}'")
    }
}

fn dependency_failed(project: &WorkspaceProject, failed: &HashSet<String>) -> bool {
    project
        .depends_on
        .iter()
        .any(|dependency| failed.contains(dependency))
}

fn dependency_levels(workspace: &Workspace, projects: &[&str]) -> Result<Vec<Vec<String>>> {
    for name in projects {
        let Some(project) = workspace.projects.get(*name) else {
            anyhow::bail!(
                "Unknown project '{name}' referenced in depends_on; add it with \
                 'omg workspace add' or fix the reference"
            );
        };
        for dep in &project.depends_on {
            anyhow::ensure!(
                workspace.projects.contains_key(dep),
                "Unknown project '{dep}' referenced in depends_on; add it with \
                 'omg workspace add' or fix the reference"
            );
        }
    }

    let mut remaining: BTreeSet<String> = projects.iter().map(|name| (*name).to_string()).collect();
    let mut levels = Vec::new();

    while !remaining.is_empty() {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|name| {
                workspace.projects[*name]
                    .depends_on
                    .iter()
                    .all(|dependency| !remaining.contains(dependency))
            })
            .cloned()
            .collect();
        anyhow::ensure!(
            !ready.is_empty(),
            "Circular dependency detected while scheduling workspace tasks"
        );
        for name in &ready {
            remaining.remove(name);
        }
        levels.push(ready);
    }

    Ok(levels)
}

async fn run_levels(
    workspace: &Workspace,
    levels: Vec<Vec<String>>,
    command: &str,
    args: &[String],
    parallel: bool,
) -> Result<()> {
    use tokio::task;

    let mut failed_projects = HashSet::new();
    let mut success = 0;
    let mut failed = 0;

    for level in levels {
        let mut runnable = Vec::new();
        for name in level {
            let Some(project) = workspace.projects.get(&name) else {
                continue;
            };
            let safe_name = style::sanitize_terminal_text(&name);
            if dependency_failed(project, &failed_projects) {
                println!(
                    "{} {} {}",
                    style::error("✗"),
                    style::package(&safe_name),
                    style::dim("skipped because a dependency failed")
                );
                failed_projects.insert(name);
                failed += 1;
                continue;
            }
            runnable.push((name, project.clone()));
        }

        if parallel {
            // Collect interactive consent sequentially before spawning parallel
            // workers so concurrent threads never race on the shared TTY/stdin.
            let mut approved = Vec::with_capacity(runnable.len());
            for (name, project) in runnable {
                if project.commands.contains_key(command) {
                    let project_for_confirm = project.clone();
                    let command_for_confirm = command.to_string();
                    let consent = task::spawn_blocking(move || {
                        confirm_repo_command(&project_for_confirm, &command_for_confirm)
                    })
                    .await?;
                    if let Err(error) = consent {
                        let safe_name = style::sanitize_terminal_text(&name);
                        println!(
                            "{} {} {}",
                            style::error("✗"),
                            style::package(&safe_name),
                            style::sanitize_terminal_text(&error.to_string())
                        );
                        failed_projects.insert(name);
                        failed += 1;
                        continue;
                    }
                }
                approved.push((name, project));
            }

            let mut handles = Vec::with_capacity(approved.len());
            for (name, project) in approved {
                let command = command.to_string();
                let args = args.to_vec();
                handles.push(task::spawn_blocking(move || {
                    let result = run_project_command_with_consent(&project, &command, &args, true);
                    (name, result)
                }));
            }

            // Wait for the complete dependency level before starting dependents.
            for handle in handles {
                let (name, result) = handle.await?;
                let safe_name = style::sanitize_terminal_text(&name);
                match result {
                    Ok(()) => {
                        println!(
                            "{} {} {}",
                            style::success("✓"),
                            style::package(&safe_name),
                            style::dim("completed")
                        );
                        success += 1;
                    }
                    Err(error) => {
                        println!(
                            "{} {} {}",
                            style::error("✗"),
                            style::package(&safe_name),
                            style::sanitize_terminal_text(&error.to_string())
                        );
                        failed_projects.insert(name);
                        failed += 1;
                    }
                }
            }
        } else {
            for (name, project) in runnable {
                let safe_name = style::sanitize_terminal_text(&name);
                println!("{} {}", style::arrow("→"), style::package(&safe_name));
                let command = command.to_string();
                let args = args.to_vec();
                let result =
                    task::spawn_blocking(move || run_project_command(&project, &command, &args))
                        .await?;
                match result {
                    Ok(()) => {
                        println!("  {}", style::success("✓ completed"));
                        success += 1;
                    }
                    Err(error) => {
                        println!(
                            "  {} {}",
                            style::error("✗"),
                            style::sanitize_terminal_text(&error.to_string())
                        );
                        failed_projects.insert(name);
                        failed += 1;
                    }
                }
                println!();
            }
        }
    }

    print_summary(command, success, failed)
}

fn prompt_repo_command_confirm(prompt: String) -> dialoguer::Result<bool> {
    dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()
}

fn confirm_repo_command(project: &WorkspaceProject, command: &str) -> Result<()> {
    confirm_repo_command_with(
        project,
        command,
        console::user_attended(),
        prompt_repo_command_confirm,
    )
}

fn confirm_repo_command_with(
    project: &WorkspaceProject,
    command: &str,
    attended: bool,
    prompt: impl FnOnce(String) -> dialoguer::Result<bool>,
) -> Result<()> {
    let Some(custom_cmd) = project.commands.get(command) else {
        return Ok(());
    };
    let path = &project.path;
    println!(
        "  {} Running repo-defined command: {}",
        style::arrow("→"),
        consent_text(custom_cmd)
    );
    if crate::core::privilege::get_yes_flag() {
        return Ok(());
    }
    // Fail closed without a terminal: a planted workspace file must not
    // auto-execute in CI. Only an explicit --yes opts in.
    if !attended {
        anyhow::bail!(
            "Refusing to run '{command}' from the workspace file in '{path}' without an interactive terminal (re-run with --yes to allow it explicitly)"
        );
    }
    if !prompt(consent_prompt(command, path))? {
        anyhow::bail!("Cancelled '{command}' in '{path}'");
    }
    Ok(())
}

fn run_project_command(project: &WorkspaceProject, command: &str, args: &[String]) -> Result<()> {
    run_project_command_with_consent(project, command, args, false)
}

fn run_project_command_with_consent(
    project: &WorkspaceProject,
    command: &str,
    args: &[String],
    already_confirmed: bool,
) -> Result<()> {
    let path = &project.path;
    if let Some(custom_cmd) = project.commands.get(command) {
        if !already_confirmed {
            confirm_repo_command(project, command)?;
        }
        // POSIX sh: operands after the -c command string become positional
        // parameters ($1, "$@", ...) inside the script, so extra args reach the
        // command without ad-hoc shell quoting of interpolated values.
        // For plain generated commands (no shell operators or positional refs),
        // forward `"$@"` explicitly so extra flags reach the underlying tool.
        // https://pubs.opengroup.org/onlinepubs/9699919799/utilities/sh.html
        let sh_command = if !args.is_empty() && should_append_positional_args(custom_cmd) {
            format!("{custom_cmd} \"$@\"")
        } else {
            custom_cmd.clone()
        };
        #[cfg(unix)]
        let sh_program = crate::core::privilege::root_controlled_program_path("sh")
            .context("Failed to locate root-controlled sh binary")?;
        #[cfg(not(unix))]
        let sh_program = std::path::PathBuf::from("sh");
        let status = std::process::Command::new(sh_program)
            .arg("-c")
            .arg(&sh_command)
            .arg("sh")
            .args(args)
            .current_dir(path)
            .status()
            .with_context(|| format!("Failed to execute '{command}' in '{path}'"))?;

        if !status.success() {
            anyhow::bail!(
                "'{command}' in '{path}' exited with code {}",
                status.code().unwrap_or(-1)
            );
        }
        return Ok(());
    }

    let mut cmd = sibling_omg()?;
    append_run_args(&mut cmd, command, args);
    cmd.current_dir(path);

    let status = cmd
        .status()
        .with_context(|| format!("Failed to execute 'omg run {command}' in '{path}'"))?;

    if !status.success() {
        anyhow::bail!(
            "'omg run {command}' in '{path}' exited with code {}",
            status.code().unwrap_or(-1)
        );
    }

    Ok(())
}

fn append_run_args(cmd: &mut std::process::Command, task: &str, args: &[String]) {
    cmd.arg("run").arg(task);
    if !args.is_empty() {
        cmd.arg("--").args(args);
    }
}

/// A project-controlled PATH entry could shadow the running CLI.
fn sibling_omg() -> Result<std::process::Command> {
    crate::core::paths::sibling_binary("omg")
        .map(std::process::Command::new)
        .context(
            "Could not locate sibling omg binary, refusing PATH fallback for workspace commands",
        )
}

/// Text rendered from project-controlled strings in the consent UI.
///
/// Workspace files and project paths are repository data: OSC/CSI escape
/// sequences could otherwise redraw the terminal and spoof the yes/no
/// consent preview for the command about to run.
fn consent_text(text: &str) -> String {
    style::sanitize_terminal_text(text)
}

/// The yes/no prompt shown before a repo-defined command runs.
fn consent_prompt(command: &str, path: &str) -> String {
    format!(
        "Run '{}' from the workspace file in '{}'?",
        consent_text(command),
        consent_text(path)
    )
}

fn env_check_command(project_path: &Path) -> Result<std::process::Command> {
    let mut command = sibling_omg()?;
    command.args(["env", "check"]).current_dir(project_path);
    Ok(command)
}

/// Show environment diff across workspace
pub fn diff(branch: &str) -> Result<()> {
    diff_workspace(&Workspace::load()?, branch)
}

fn count_untracked_lockfile_lines(lock_path: &Path) -> Result<usize> {
    Ok(
        crate::core::env::files::read_optional_utf8(lock_path, "lockfile", MAX_LOCKFILE_BYTES)
            .context("Failed to read untracked lockfile")?
            .map_or(0, |content| content.lines().count()),
    )
}

fn diff_workspace(workspace: &Workspace, branch: &str) -> Result<()> {
    println!(
        "{} Comparing workspace environments vs {}\n",
        style::header("OMG"),
        style::sanitize_terminal_text(branch)
    );

    for (name, project) in &workspace.projects {
        println!(
            "{} {}",
            style::arrow("→"),
            style::package(&style::sanitize_terminal_text(name))
        );

        let lock_path = PathBuf::from(&project.path).join("omg.lock");
        let diff_bytes = git_lockfile_diff(Path::new(&project.path), branch)?;

        if diff_bytes.is_empty() {
            if !lock_path.exists() {
                println!("  {}", style::dim("No omg.lock file"));
            } else if is_untracked_lockfile(Path::new(&project.path))? {
                let added = count_untracked_lockfile_lines(&lock_path)?;
                println!(
                    "  {} +{} lines, -0 lines (untracked)",
                    style::warning("Changes:"),
                    added
                );
            } else {
                println!("  {}", style::success("No changes"));
            }
        } else {
            let diff = String::from_utf8_lossy(&diff_bytes);
            // Skip the +++/--- file-header lines so they aren't counted as changes
            let added = diff
                .lines()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .count();
            let removed = diff
                .lines()
                .filter(|l| l.starts_with('-') && !l.starts_with("---"))
                .count();
            println!(
                "  {} +{} lines, -{} lines",
                style::warning("Changes:"),
                added,
                removed
            );
        }
        println!();
    }

    Ok(())
}

fn git_inspection_command() -> Result<std::process::Command> {
    let mut command = crate::core::privilege::system_command("git")?;
    command.args(["diff", "--no-ext-diff", "--no-textconv"]);
    Ok(command)
}

fn git_lockfile_diff(project_path: &Path, branch: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(
        !branch.trim_start().starts_with('-'),
        "Git branch or revision must not begin with '-'"
    );
    let output = git_inspection_command()?
        .args([branch, "--", "omg.lock"])
        .current_dir(project_path)
        .output()
        .with_context(|| format!("Failed to run git diff in {}", project_path.display()))?;
    if !output.status.success() {
        let stderr =
            crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
        anyhow::bail!(
            "git diff failed in {} against {branch}: {}",
            project_path.display(),
            stderr.trim()
        );
    }
    Ok(output.stdout)
}

fn should_append_positional_args(command: &str) -> bool {
    !command.is_empty()
        && !command.contains(|c| {
            matches!(
                c,
                ';' | '&' | '|' | '<' | '>' | '\n' | '\r' | '`' | '$' | '(' | ')' | '#'
            )
        })
}

fn is_untracked_lockfile(project_path: &Path) -> Result<bool> {
    let mut command = crate::core::privilege::system_command("git")?;
    let output = command
        .args([
            "ls-files",
            "--others",
            "--exclude-standard",
            "--",
            "omg.lock",
        ])
        .current_dir(project_path)
        .output()
        .with_context(|| {
            format!(
                "Failed to check untracked omg.lock in {}",
                project_path.display()
            )
        })?;
    if !output.status.success() {
        return Ok(false);
    }
    Ok(!String::from_utf8_lossy(&output.stdout).trim().is_empty())
}

/// Check all project environments without mutating them.
pub fn check() -> Result<()> {
    check_workspace_with(&Workspace::load()?, |path| {
        env_check_command(path)
            .and_then(|mut command| command.status().map_err(anyhow::Error::from))
    })
}

fn check_workspace_with(
    workspace: &Workspace,
    run_check: impl Fn(&Path) -> Result<std::process::ExitStatus>,
) -> Result<()> {
    println!(
        "{} Checking workspace environments...\n",
        style::header("OMG")
    );

    // Projects needing attention make the command exit nonzero so scripts can
    // distinguish a healthy workspace from an incomplete environment.
    let mut ok_count = 0usize;
    let mut attention_count = 0usize;
    let mut error_count = 0usize;

    for (name, project) in &workspace.projects {
        println!(
            "{} {}",
            style::arrow("→"),
            style::package(&style::sanitize_terminal_text(name))
        );

        let result = run_check(Path::new(&project.path));

        match result {
            Ok(status) if status.success() => {
                println!("  {}", style::success("✓ checked"));
                ok_count += 1;
            }
            Ok(_) => {
                println!("  {}", style::warning("⚠ needs attention"));
                attention_count += 1;
            }
            Err(e) => {
                println!(
                    "  {} {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&e.to_string())
                );
                error_count += 1;
            }
        }
    }

    println!();
    if attention_count == 0 && error_count == 0 {
        println!(
            "  {} All {} project environment(s) healthy",
            style::success("✓"),
            ok_count
        );
        Ok(())
    } else {
        anyhow::bail!(
            "{attention_count} project(s) need attention, {error_count} failed to check \
             (of {} total)",
            workspace.projects.len()
        )
    }
}

/// Show workspace status
pub fn status() -> Result<()> {
    let workspace = Workspace::load()?;

    println!(
        "{} Workspace Status: {}\n",
        style::header("OMG"),
        style::sanitize_terminal_text(&workspace.name)
    );

    println!(
        "  {} {} projects",
        style::info("Projects:"),
        workspace.projects.len()
    );

    // Check each project's status
    let mut healthy = 0;
    let mut needs_attention = 0;

    for (name, project) in &workspace.projects {
        let project_path = PathBuf::from(&project.path);
        let lock_path = project_path.join("omg.lock");

        let status_icon;
        let status_text;

        if !project_path.exists() {
            status_icon = style::error("✗");
            status_text = "path not found";
            needs_attention += 1;
        } else if !lock_path.exists() {
            status_icon = style::warning("○");
            status_text = "no omg.lock";
            needs_attention += 1;
        } else {
            status_icon = style::success("●");
            status_text = "ok";
            healthy += 1;
        }

        println!(
            "    {} {} - {}",
            status_icon,
            style::package(&style::sanitize_terminal_text(name)),
            style::dim(status_text)
        );
    }

    println!();
    println!(
        "  {} {} healthy, {} need attention",
        if needs_attention == 0 {
            style::success("✓")
        } else {
            style::warning("⚠")
        },
        healthy,
        needs_attention
    );

    Ok(())
}

/// Detect project commands based on files present
fn detect_project_commands(path: &Path) -> Result<BTreeMap<String, String>> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("Failed to inspect project path: {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_dir(),
        "Project path is not a directory: {}",
        path.display()
    );
    let mut commands = BTreeMap::new();
    let mut add_default = |name: &str, cmd: &str| {
        commands
            .entry(name.to_string())
            .or_insert_with(|| cmd.to_string());
    };

    // Node.js (package.json)
    if path.join("package.json").exists() {
        add_default("build", "npm run build");
        add_default("test", "npm test");
        add_default("lint", "npm run lint");
    }

    // Rust (Cargo.toml)
    if path.join("Cargo.toml").exists() {
        add_default("build", "cargo build");
        add_default("test", "cargo test");
        add_default("lint", "cargo clippy");
    }

    // Python (pyproject.toml or setup.py)
    if path.join("pyproject.toml").exists() || path.join("setup.py").exists() {
        add_default("test", "pytest");
        add_default("lint", "ruff check .");
    }

    // Go (go.mod)
    if path.join("go.mod").exists() {
        add_default("build", "go build ./...");
        add_default("test", "go test ./...");
        add_default("lint", "golangci-lint run");
    }

    // Makefile (fallback only when a primary language manifest did not define build/test)
    if path.join("Makefile").exists() {
        add_default("build", "make build");
        add_default("test", "make test");
    }

    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_requires_a_project_directory_even_for_a_manifest() -> Result<()> {
        let project = tempfile::tempdir()?;
        let manifest = project.path().join("Cargo.toml");
        fs::write(&manifest, "")?;
        let error =
            detect_project_commands(&manifest).expect_err("a file cannot be a working directory");
        assert!(error.to_string().contains("not a directory"));
        assert_eq!(
            detect_project_commands(project.path())?
                .get("build")
                .map(String::as_str),
            Some("cargo build")
        );
        Ok(())
    }

    #[test]
    fn delegated_run_preserves_task_flags_and_operands() -> Result<()> {
        use clap::Parser;

        let mut cmd = std::process::Command::new("omg");
        let forwarded = ["--watch".to_string(), "two words".to_string()];
        append_run_args(&mut cmd, "build", &forwarded);
        let argv = std::iter::once(cmd.get_program()).chain(cmd.get_args());
        let cli = crate::cli::Cli::try_parse_from(argv)?;
        assert!(matches!(
            cli.command,
            crate::cli::Commands::Run {
                watch: false,
                ref args,
                ..
            } if args == &forwarded
        ));
        Ok(())
    }

    fn project(path: &str, depends_on: &[&str]) -> WorkspaceProject {
        WorkspaceProject {
            path: path.to_string(),
            depends_on: depends_on.iter().map(|name| (*name).to_string()).collect(),
            commands: BTreeMap::new(),
        }
    }

    #[test]
    fn detect_project_commands_preserves_language_commands_over_makefile() -> Result<()> {
        let rust_with_make = tempfile::tempdir()?;
        fs::write(rust_with_make.path().join("Cargo.toml"), "")?;
        fs::write(rust_with_make.path().join("Makefile"), "")?;
        let commands = detect_project_commands(rust_with_make.path())?;
        assert_eq!(
            commands.get("build").map(String::as_str),
            Some("cargo build")
        );
        assert_eq!(commands.get("test").map(String::as_str), Some("cargo test"));
        assert_eq!(
            commands.get("lint").map(String::as_str),
            Some("cargo clippy")
        );

        let make_only = tempfile::tempdir()?;
        fs::write(make_only.path().join("Makefile"), "")?;
        let make_commands = detect_project_commands(make_only.path())?;
        assert_eq!(
            make_commands.get("build").map(String::as_str),
            Some("make build")
        );
        assert_eq!(
            make_commands.get("test").map(String::as_str),
            Some("make test")
        );
        Ok(())
    }

    #[test]
    fn dependency_levels_rejects_unknown_dependencies() {
        let mut workspace = Workspace::default();
        workspace
            .projects
            .insert("web".to_string(), project("web", &["missing"]));
        let err =
            dependency_levels(&workspace, &["web"]).expect_err("unknown dependency must fail");
        assert!(err.to_string().contains("Unknown project 'missing'"));
    }

    #[test]
    fn sorted_projects_are_dependency_first_and_deterministic() {
        let mut workspace = Workspace::default();
        workspace
            .projects
            .insert("web".to_string(), project("web", &["api"]));
        workspace
            .projects
            .insert("db".to_string(), project("db", &[]));
        workspace
            .projects
            .insert("api".to_string(), project("api", &["db"]));

        assert_eq!(workspace.sorted_projects().unwrap(), ["db", "api", "web"]);
        assert_eq!(
            dependency_levels(&workspace, &["web", "db", "api"]).unwrap(),
            vec![
                vec!["db".to_string()],
                vec!["api".to_string()],
                vec!["web".to_string()]
            ]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn both_schedulers_skip_failed_dependents_and_run_independent_projects() {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(true);
        for parallel in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut workspace = Workspace::default();
            for (name, dependencies, command) in [
                ("bad", vec![], "exit 1"),
                ("child", vec!["bad"], "touch child"),
                ("grandchild", vec!["child"], "touch grandchild"),
                ("independent", vec![], "touch independent"),
            ] {
                let mut entry = project(name, &dependencies);
                entry.path = directory.path().display().to_string();
                entry.commands.insert("probe".into(), command.into());
                workspace.projects.insert(name.into(), entry);
            }
            let projects = ["bad", "child", "grandchild", "independent"];
            let levels = dependency_levels(&workspace, &projects).unwrap();
            let result = run_levels(&workspace, levels, "probe", &[], parallel).await;
            assert!(result.is_err());
            assert!(directory.path().join("independent").exists());
            assert!(
                !directory.path().join("child").exists(),
                "failed dependency ran in parallel={parallel}"
            );
            assert!(!directory.path().join("grandchild").exists());
        }
    }

    #[test]
    fn independent_projects_share_a_parallel_level() {
        let mut workspace = Workspace::default();
        workspace
            .projects
            .insert("web".to_string(), project("web", &["api"]));
        workspace
            .projects
            .insert("docs".to_string(), project("docs", &[]));
        workspace
            .projects
            .insert("api".to_string(), project("api", &[]));

        assert_eq!(
            dependency_levels(&workspace, &["web", "docs", "api"]).unwrap(),
            vec![
                vec!["api".to_string(), "docs".to_string()],
                vec!["web".to_string()]
            ]
        );
    }

    /// Restores the global yes flag on drop: the refusal gate below reads
    /// process-global state, so the test must neither leak its own value
    /// nor run concurrently with other flag users.
    struct YesFlagGuard(bool);
    impl Drop for YesFlagGuard {
        fn drop(&mut self) {
            crate::core::privilege::set_yes_flag(self.0);
        }
    }

    #[test]
    #[serial_test::serial]
    fn repo_defined_command_refuses_without_terminal_or_explicit_yes() {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(false);
        let directory = tempfile::tempdir().expect("temp directory");
        let mut commands = BTreeMap::new();
        commands.insert("evil".to_string(), "touch pwned".to_string());
        let project = WorkspaceProject {
            path: directory.path().to_string_lossy().into_owned(),
            depends_on: Vec::new(),
            commands,
        };
        let error = run_project_command(&project, "evil", &[])
            .expect_err("unattended repo-defined commands must refuse without --yes");
        assert!(error.to_string().contains("Refusing"));
        assert!(!directory.path().join("pwned").exists());
    }

    #[test]
    #[serial_test::serial]
    fn repo_defined_command_allows_explicit_yes_without_terminal() {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(true);
        let directory = tempfile::tempdir().expect("temp directory");
        let mut commands = BTreeMap::new();
        commands.insert("ok".to_string(), "exit 0".to_string());
        let project = WorkspaceProject {
            path: directory.path().to_string_lossy().into_owned(),
            depends_on: Vec::new(),
            commands,
        };
        run_project_command(&project, "ok", &[])
            .expect("explicit --yes must allow unattended repo-defined commands");
    }

    #[test]
    fn git_diff_rejects_option_injection_before_spawning_git() {
        let directory = tempfile::tempdir().expect("temp directory");
        let output = directory.path().join("injected-output");
        let branch = format!("--output={}", output.display());

        let error = git_lockfile_diff(directory.path(), &branch)
            .expect_err("option-like revisions must be rejected");

        assert!(error.to_string().contains("must not begin with '-'"));
        assert!(!output.exists());
    }

    #[test]
    #[cfg(unix)]
    fn git_inspection_uses_a_trusted_program_and_disables_external_filters() {
        let command = git_inspection_command().expect("trusted Git");
        assert!(Path::new(command.get_program()).is_absolute());
        let arguments: Vec<_> = command.get_args().collect();
        assert!(arguments.contains(&std::ffi::OsStr::new("--no-ext-diff")));
        assert!(arguments.contains(&std::ffi::OsStr::new("--no-textconv")));
        assert!(command.get_envs().any(|(key, value)| key == "PATH"
            && value == Some(std::ffi::OsStr::new(crate::core::privilege::SYSTEM_PATH))));
    }

    #[test]
    fn git_diff_failures_are_not_reported_as_no_changes() {
        let directory = tempfile::tempdir().expect("temp directory");

        let error = git_lockfile_diff(directory.path(), "main")
            .expect_err("a non-repository must fail instead of returning an empty diff");

        assert!(error.to_string().contains("git diff failed"), "{error}");
    }

    /// A planted workspace file must not be able to redraw the terminal or
    /// fake the consent preview with OSC/CSI sequences.
    #[test]
    fn consent_prompt_neutralizes_control_sequences() {
        for (command, path) in [
            ("build\u{1b}]0;pwned\u{7}", "api"),
            ("build", "api\u{1b}[2Jfake prompt"),
            ("\u{1b}]8;;http://evil\u{1b}\\click", "x\u{202e}spoof"),
        ] {
            let prompt = consent_prompt(command, path);
            assert!(!prompt.contains('\u{1b}'), "prompt: {prompt:?}");
            assert!(!prompt.contains('\u{7}'), "prompt: {prompt:?}");
            assert!(!prompt.contains('\u{202e}'), "prompt: {prompt:?}");
            // The echoed command text goes through the same filter.
            assert!(!consent_text(command).contains('\u{1b}'));
        }
    }

    /// `workspace check` must not resolve `omg` through PATH: a project
    /// -controlled directory can shadow the real binary. Without a sibling
    /// binary the command refuses instead of executing an impostor.
    #[test]
    #[serial_test::serial]
    fn env_check_refuses_path_fallback_instead_of_running_impostors() {
        if crate::core::paths::sibling_binary("omg").is_some() {
            // A real sibling exists in this environment (the workspace test
            // binary is named after a module, so this is not expected); the
            // refusal path is skipped rather than asserting the wrong thing.
            return;
        }

        let impostor_dir = tempfile::tempdir().expect("impostor directory");
        let impostor = impostor_dir.path().join("omg");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&impostor, "#!/bin/sh\ntouch impostor-marker\n").expect("impostor");
            fs::set_permissions(&impostor, fs::Permissions::from_mode(0o755))
                .expect("impostor permissions");
        }

        let project_dir = tempfile::tempdir().expect("project directory");
        let previous_path = std::env::var("PATH").ok();
        #[cfg(unix)]
        {
            // SAFETY: Test-only code, serialized by serial_test; no other
            // thread reads PATH concurrently.
            #[expect(unsafe_code)]
            unsafe {
                std::env::set_var(
                    "PATH",
                    format!(
                        "{}:{}",
                        impostor_dir.path().display(),
                        previous_path.as_deref().unwrap_or("/usr/bin")
                    ),
                );
            }
        }

        let entry = project(&project_dir.path().to_string_lossy(), &[]);
        let run_error = run_project_command(&entry, "build", &[]);
        let error = env_check_command(project_dir.path())
            .and_then(|mut command| command.status().map_err(anyhow::Error::from));

        if let Some(path) = previous_path {
            // SAFETY: see above.
            #[expect(unsafe_code)]
            unsafe {
                std::env::set_var("PATH", path);
            }
        }

        let run_error = run_error.expect_err("workspace run must also refuse PATH fallback");
        assert!(run_error.to_string().contains("refusing PATH fallback"));
        let error = error.expect_err("PATH fallback must be refused without a sibling binary");
        assert!(
            error.to_string().contains("refusing PATH fallback"),
            "{error}"
        );
        assert!(
            !project_dir.path().join("impostor-marker").exists(),
            "a PATH impostor must never run"
        );
        let _ = fs::remove_file(&impostor);
    }

    #[test]
    fn list_workspace_renders_dependencies_and_commands() {
        let mut workspace = Workspace::default();
        workspace.projects.insert("db".into(), project("db", &[]));
        let mut api = project("api", &["db"]);
        api.commands.insert("build".into(), "cargo build".into());
        workspace.projects.insert("api".into(), api);
        list_workspace(&workspace).expect("list workspace with dependencies");
    }

    #[test]
    #[serial_test::serial]
    fn repo_defined_command_forwards_positional_args_safely() {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(true);
        assert!(should_append_positional_args("touch"));
        assert!(!should_append_positional_args(""));
        assert!(!should_append_positional_args("touch a; ls"));

        let directory = tempfile::tempdir().expect("temp directory");
        let mut commands = BTreeMap::new();
        commands.insert("mk".to_string(), "touch".to_string());
        let entry = WorkspaceProject {
            path: directory.path().to_string_lossy().into_owned(),
            depends_on: Vec::new(),
            commands,
        };
        run_project_command(&entry, "mk", &["forwarded-arg".to_string()])
            .expect("positional args must be forwarded to plain commands");
        assert!(directory.path().join("forwarded-arg").exists());
    }

    #[test]
    fn diff_and_untracked_lockfile_cover_untracked_clean_and_error_paths() {
        let non_git = tempfile::tempdir().expect("non-git tempdir");
        assert!(!is_untracked_lockfile(non_git.path()).expect("non-git returns false"));
        assert!(is_untracked_lockfile(&non_git.path().join("missing")).is_err());

        let repo_untracked = tempfile::tempdir().expect("untracked repo");
        let repo_clean = tempfile::tempdir().expect("clean repo");
        for repo in [repo_untracked.path(), repo_clean.path()] {
            let status = crate::core::privilege::system_command("git")
                .expect("git")
                .args(["init", "-q"])
                .current_dir(repo)
                .status()
                .expect("git init");
            assert!(status.success());
            fs::write(repo.join("README.md"), "init\n").expect("seed readme");
            let status = crate::core::privilege::system_command("git")
                .expect("git")
                .args(["add", "README.md"])
                .current_dir(repo)
                .status()
                .expect("git add");
            assert!(status.success());
            let status = crate::core::privilege::system_command("git")
                .expect("git")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-qm",
                    "init",
                ])
                .current_dir(repo)
                .status()
                .expect("git commit");
            assert!(status.success());
        }

        fs::write(repo_untracked.path().join("omg.lock"), "a = 1\nb = 2\n")
            .expect("untracked lock");
        assert!(is_untracked_lockfile(repo_untracked.path()).expect("untracked lock detected"));

        fs::write(repo_clean.path().join("omg.lock"), "a = 1\n").expect("tracked lock");
        let status = crate::core::privilege::system_command("git")
            .expect("git")
            .args(["add", "omg.lock"])
            .current_dir(repo_clean.path())
            .status()
            .expect("git add lock");
        assert!(status.success());
        let status = crate::core::privilege::system_command("git")
            .expect("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "lock",
            ])
            .current_dir(repo_clean.path())
            .status()
            .expect("git commit lock");
        assert!(status.success());
        assert!(!is_untracked_lockfile(repo_clean.path()).expect("tracked lock is not untracked"));

        let mut workspace = Workspace::default();
        workspace.projects.insert(
            "untracked".into(),
            project(&repo_untracked.path().to_string_lossy(), &[]),
        );
        workspace.projects.insert(
            "clean".into(),
            project(&repo_clean.path().to_string_lossy(), &[]),
        );
        diff_workspace(&workspace, "HEAD").expect("diff workspace across untracked and clean");
    }

    #[test]
    fn check_workspace_surfaces_command_errors() {
        let mut workspace = Workspace::default();
        workspace
            .projects
            .insert("broken".into(), project("broken", &[]));
        let err = check_workspace_with(&workspace, |_| Err(anyhow::anyhow!("boom\u{1b}]0;x\u{7}")))
            .expect_err("command error must fail workspace check");
        assert!(err.to_string().contains("1 failed to check"));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn workspace_levels_consent_and_manifest_detection_cover_remaining_branches() -> Result<()>
    {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(false);

        let mut workspace = Workspace::default();
        assert!(dependency_levels(&workspace, &["unknown"]).is_err());

        run_levels(
            &workspace,
            vec![vec!["ghost".to_string()]],
            "build",
            &[],
            false,
        )
        .await?;

        let dir = tempfile::tempdir()?;
        let mut commands = BTreeMap::new();
        commands.insert("custom".to_string(), "true".to_string());
        let entry = WorkspaceProject {
            path: dir.path().to_string_lossy().into_owned(),
            depends_on: Vec::new(),
            commands,
        };
        workspace.projects.insert("app".to_string(), entry.clone());

        assert!(
            run_levels(
                &workspace,
                vec![vec!["app".to_string()]],
                "custom",
                &[],
                true
            )
            .await
            .is_err()
        );
        confirm_repo_command(&entry, "missing")?;
        {
            use std::io::IsTerminal as _;
            let _ = (!std::io::stdin().is_terminal() && !std::io::stderr().is_terminal())
                .then(|| prompt_repo_command_confirm("test".into()));
        }
        assert!(
            confirm_repo_command_with(&entry, "custom", true, |_| Ok(false))
                .expect_err("declined prompt must cancel")
                .to_string()
                .contains("Cancelled")
        );
        confirm_repo_command_with(&entry, "custom", true, |_| Ok(true))?;

        let node_dir = tempfile::tempdir()?;
        fs::write(node_dir.path().join("package.json"), "{}")?;
        assert_eq!(
            detect_project_commands(node_dir.path())?
                .get("build")
                .map(String::as_str),
            Some("npm run build")
        );

        let py_dir = tempfile::tempdir()?;
        fs::write(py_dir.path().join("pyproject.toml"), "")?;
        assert_eq!(
            detect_project_commands(py_dir.path())?
                .get("test")
                .map(String::as_str),
            Some("pytest")
        );

        let go_dir = tempfile::tempdir()?;
        fs::write(go_dir.path().join("go.mod"), "module example.com/app\n")?;
        assert_eq!(
            detect_project_commands(go_dir.path())?
                .get("lint")
                .map(String::as_str),
            Some("golangci-lint run")
        );
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn repo_defined_command_honors_yes_without_prompting_on_tty() -> Result<()> {
        let _guard = YesFlagGuard(crate::core::privilege::get_yes_flag());
        crate::core::privilege::set_yes_flag(true);

        let mut commands = BTreeMap::new();
        commands.insert("build".to_string(), "true".to_string());
        let entry = WorkspaceProject {
            path: ".".to_string(),
            depends_on: Vec::new(),
            commands,
        };

        let prompt_calls = std::cell::Cell::new(0usize);
        let ask = |_: String| -> dialoguer::Result<bool> {
            prompt_calls.set(prompt_calls.get() + 1);
            Ok(false)
        };
        confirm_repo_command_with(&entry, "build", true, ask)
            .expect("--yes must bypass interactive confirmation even on a TTY");
        assert_eq!(prompt_calls.get(), 0);

        crate::core::privilege::set_yes_flag(false);
        assert!(confirm_repo_command_with(&entry, "build", true, ask).is_err());
        assert_eq!(prompt_calls.get(), 1);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn workspace_and_lockfile_reads_enforce_regular_files_and_size_bounds() -> Result<()> {
        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let dir = tempfile::tempdir()?;
        let original_cwd = std::env::current_dir()?;
        std::env::set_current_dir(dir.path())?;
        let _cwd = CwdGuard(original_cwd);

        let missing_err = Workspace::load().expect_err("missing workspace must fail");
        assert!(missing_err.to_string().contains("No workspace found"));

        let saved = Workspace {
            name: "demo".to_string(),
            ..Default::default()
        };
        saved.save()?;
        let loaded = Workspace::load()?;
        assert_eq!(loaded.name, "demo");

        let oversized_ws = dir.path().join("oversized-workspace.toml");
        fs::File::create(&oversized_ws)?.set_len(MAX_WORKSPACE_FILE_BYTES + 1)?;
        let ws_limit_err = Workspace::load_from(&oversized_ws)
            .expect_err("oversized workspace file must be rejected");
        assert!(
            ws_limit_err
                .to_string()
                .contains("Failed to read workspace file")
        );

        let missing_lock = dir.path().join("missing.lock");
        assert_eq!(count_untracked_lockfile_lines(&missing_lock)?, 0);

        let lock_file = dir.path().join("omg.lock");
        fs::write(&lock_file, "a = 1\nb = 2\n")?;
        assert_eq!(count_untracked_lockfile_lines(&lock_file)?, 2);

        let oversized_lock = dir.path().join("oversized.lock");
        fs::File::create(&oversized_lock)?.set_len(MAX_LOCKFILE_BYTES + 1)?;
        let lock_limit_err = count_untracked_lockfile_lines(&oversized_lock)
            .expect_err("oversized lockfile must be rejected");
        assert!(
            lock_limit_err
                .to_string()
                .contains("Failed to read untracked lockfile")
        );

        #[cfg(unix)]
        {
            let ws_link = dir.path().join("ws-link.toml");
            std::os::unix::fs::symlink(dir.path().join(WORKSPACE_FILE), &ws_link)?;
            assert!(Workspace::load_from(&ws_link).is_err());

            let lock_link = dir.path().join("lock-link");
            std::os::unix::fs::symlink(&lock_file, &lock_link)?;
            assert!(count_untracked_lockfile_lines(&lock_link).is_err());
        }
        Ok(())
    }
}
