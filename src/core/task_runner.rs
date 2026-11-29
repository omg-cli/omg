use crate::cli::style;
use anyhow::{Context, Result};
use dialoguer::{Confirm, Select, theme::ColorfulTheme};
use semver::{Version, VersionReq};
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::runtime_resolver::find_in_path;
use crate::hooks;
use crate::runtimes::rust::RustManager;
use crate::runtimes::{BunManager, NodeManager};

static TASK_SETUP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_task_setup() -> std::sync::MutexGuard<'static, ()> {
    TASK_SETUP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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

fn read_optional_file(path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    const MAX_TASK_FILE_BYTES: u64 = 1024 * 1024;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Retain regular-file symlink compatibility, but never wait for a FIFO.
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to read {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to stat {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "Task file {} is not a regular file; refusing to load",
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= MAX_TASK_FILE_BYTES,
        "Task file {} exceeds {} bytes; refusing to load",
        path.display(),
        MAX_TASK_FILE_BYTES
    );
    let mut content = String::new();
    file.take(MAX_TASK_FILE_BYTES + 1)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= MAX_TASK_FILE_BYTES,
        "Task file {} exceeds {} bytes; refusing to load",
        path.display(),
        MAX_TASK_FILE_BYTES
    );
    Ok(Some(content))
}

impl TaskDetector {
    pub fn new(current_dir: PathBuf) -> Result<Self> {
        let config = Self::load_config(&current_dir)?;
        Ok(Self {
            current_dir,
            config,
        })
    }

    fn load_config(path: &Path) -> Result<OmgProjectConfig> {
        let config_path = path.join(".omg.toml");
        let Some(content) = read_optional_file(&config_path)? else {
            return Ok(OmgProjectConfig::default());
        };
        toml::from_str(&content)
            .with_context(|| format!("Failed to parse {}", config_path.display()))
    }

    fn detect_js_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        let Some(package_manager) = detect_js_package_manager(&self.current_dir)? else {
            return Ok(());
        };
        let js_ecosystem = if package_manager == "bun" {
            Ecosystem::Bun
        } else {
            Ecosystem::Node
        };

        let path = self.current_dir.join("package.json");
        let mut has_install_script = false;
        if let Some(content) = read_optional_file(&path)? {
            let pkg: PackageJson = serde_json::from_str(&content)
                .with_context(|| format!("Failed to parse {}", path.display()))?;
            if let Some(scripts) = pkg.scripts {
                has_install_script = scripts.contains_key("install");
                for (name, _) in scripts {
                    tasks.push(Task {
                        name: name.clone(),
                        command: package_manager.clone(),
                        args: vec!["run".to_string(), name],
                        source: "package.json".to_string(),
                        ecosystem: js_ecosystem.clone(),
                    });
                }
            }
        }

        if !has_install_script {
            tasks.push(Task {
                name: "install".to_string(),
                command: package_manager,
                args: vec!["install".to_string()],
                source: "package.json".to_string(),
                ecosystem: js_ecosystem,
            });
        }
        Ok(())
    }

    fn detect_deno_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        let path = self.current_dir.join("deno.json");
        let Some(content) = read_optional_file(&path)? else {
            return Ok(());
        };
        let pkg: DenoJson = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        let Some(dtasks) = pkg.tasks else {
            return Ok(());
        };
        for (name, _) in dtasks {
            tasks.push(Task {
                name: name.clone(),
                command: "deno".to_string(),
                args: vec!["task".to_string(), name],
                source: "deno.json".to_string(),
                ecosystem: Ecosystem::Deno,
            });
        }
        Ok(())
    }

    fn detect_php_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        let path = self.current_dir.join("composer.json");
        let Some(content) = read_optional_file(&path)? else {
            return Ok(());
        };
        let pkg: ComposerJson = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        let Some(scripts) = pkg.scripts else {
            return Ok(());
        };
        for (name, _) in scripts {
            tasks.push(Task {
                name: name.clone(),
                command: "composer".to_string(),
                args: vec!["run-script".to_string(), name],
                source: "composer.json".to_string(),
                ecosystem: Ecosystem::Php,
            });
        }
        Ok(())
    }

    fn detect_rust_tasks(&self, tasks: &mut Vec<Task>) {
        if self.current_dir.join("Cargo.toml").exists() {
            for t in ["build", "test", "check", "run", "clippy", "fmt"] {
                tasks.push(Task {
                    name: t.to_string(),
                    command: "cargo".to_string(),
                    args: vec![t.to_string()],
                    source: "Cargo.toml".to_string(),
                    ecosystem: Ecosystem::Rust,
                });
            }
        }
    }

    fn detect_makefile_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        let path = self.current_dir.join("Makefile");
        let Some(content) = read_optional_file(&path)? else {
            return Ok(());
        };
        let mut seen = std::collections::HashSet::new();
        for line in content.lines() {
            // Recipe lines and comments are never rules.
            if line.starts_with('\t') || line.trim_start().starts_with('#') {
                continue;
            }
            let Some((targets, after_colon)) = line.split_once(':') else {
                continue;
            };
            // Variable values commonly contain colons (URLs, PATH-like
            // values). If assignment syntax appears before the first colon,
            // the left fragment is not a target list.
            if targets.contains('=') {
                continue;
            }
            // Colon-style variable assignments (`A := b`, `A ::= b`) have `=`
            // immediately after the colon (modulo the assignment operator's
            // own colons); rule lines never do.
            let normalized = after_colon.trim_start().trim_start_matches(':');
            if normalized.starts_with('=') || normalized.contains('%') {
                // `%` on the right side marks a pattern/static-pattern rule,
                // whose left side is not a plain runnable target.
                continue;
            }
            for target in targets.split_whitespace() {
                let is_target_like = !target.is_empty()
                    && !target.contains('=')
                    && !target.contains('.')
                    && !target.contains('%')
                    && !target.contains('$')
                    && !target.starts_with('#');
                // Deduplicate repeated targets so `resolve` does not present
                // identical duplicates as an ambiguous multi-match.
                if is_target_like && seen.insert(target) {
                    tasks.push(Task {
                        name: target.to_string(),
                        command: "make".to_string(),
                        args: vec![target.to_string()],
                        source: "Makefile".to_string(),
                        ecosystem: Ecosystem::Make,
                    });
                }
            }
        }
        Ok(())
    }

    fn detect_python_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        let pyproject = self.current_dir.join("pyproject.toml");
        if let Some(content) = read_optional_file(&pyproject)? {
            let proj: PyProject = toml::from_str(&content)
                .with_context(|| format!("Failed to parse {}", pyproject.display()))?;
            if let Some(scripts) = proj
                .tool
                .and_then(|tool| tool.poetry)
                .and_then(|p| p.scripts)
            {
                for (name, _) in scripts {
                    tasks.push(Task {
                        name: name.clone(),
                        command: "poetry".to_string(),
                        args: vec!["run".to_string(), name],
                        source: "pyproject.toml".to_string(),
                        ecosystem: Ecosystem::Python,
                    });
                }
            }
        }

        let pipfile = self.current_dir.join("Pipfile");
        if let Some(content) = read_optional_file(&pipfile)? {
            let mut in_scripts = false;
            for line in content.lines() {
                let line = line.trim();
                if line == "[scripts]" {
                    in_scripts = true;
                    continue;
                }
                if line.starts_with('[') && line != "[scripts]" {
                    in_scripts = false;
                }
                if in_scripts
                    && !line.is_empty()
                    && !line.starts_with('#')
                    && let Some((key, _)) = line.split_once('=')
                {
                    let key = key.trim();
                    tasks.push(Task {
                        name: key.to_string(),
                        command: "pipenv".to_string(),
                        args: vec!["run".to_string(), key.to_string()],
                        source: "Pipfile".to_string(),
                        ecosystem: Ecosystem::Python,
                    });
                }
            }
        }
        Ok(())
    }

    /// Discover native tasks using the same bounded project layers as env/pins.
    fn detect_mise_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
        for task in load_native_mise_tasks(&self.current_dir)?.into_values() {
            tasks.push(Task {
                name: task.name.clone(),
                command: "sh".to_string(),
                args: vec!["-c".to_string(), task.script(), task.name.clone()],
                source: task
                    .source
                    .strip_prefix(&self.current_dir)
                    .unwrap_or(&task.source)
                    .display()
                    .to_string(),
                ecosystem: Ecosystem::Mise,
            });
        }
        Ok(())
    }

    fn detect_java_tasks(&self, tasks: &mut Vec<Task>) {
        if self.current_dir.join("pom.xml").exists() {
            for t in ["clean", "compile", "test", "package", "install"] {
                tasks.push(Task {
                    name: t.to_string(),
                    command: "mvn".to_string(),
                    args: vec![t.to_string()],
                    source: "pom.xml".to_string(),
                    ecosystem: Ecosystem::Java,
                });
            }
        }
        if self.current_dir.join("build.gradle").exists()
            || self.current_dir.join("build.gradle.kts").exists()
        {
            for t in ["build", "test", "run", "clean"] {
                tasks.push(Task {
                    name: t.to_string(),
                    command: "./gradlew".to_string(),
                    args: vec![t.to_string()],
                    source: "build.gradle".to_string(),
                    ecosystem: Ecosystem::Java,
                });
            }
        }
    }

    pub fn detect(&self) -> Result<Vec<Task>> {
        let mut tasks = Vec::new();

        self.detect_js_tasks(&mut tasks)?;
        self.detect_deno_tasks(&mut tasks)?;
        self.detect_php_tasks(&mut tasks)?;
        self.detect_rust_tasks(&mut tasks);
        self.detect_makefile_tasks(&mut tasks)?;
        self.detect_python_tasks(&mut tasks)?;
        self.detect_java_tasks(&mut tasks);
        self.detect_mise_tasks(&mut tasks)?;

        if self.current_dir.join("Taskfile.yml").exists()
            || self.current_dir.join("Taskfile.yaml").exists()
        {
            tasks.push(Task {
                name: "list".to_string(),
                command: "task".to_string(),
                args: vec!["--list".to_string()],
                source: "Taskfile.yml".to_string(),
                ecosystem: Ecosystem::Go,
            });
        }

        if self.current_dir.join("Rakefile").exists() {
            tasks.push(Task {
                name: "tasks".to_string(),
                command: "rake".to_string(),
                args: vec!["-T".to_string()],
                source: "Rakefile".to_string(),
                ecosystem: Ecosystem::Ruby,
            });
        }

        Ok(tasks)
    }

    pub fn resolve(&self, task_name: &str, using: Option<&str>, all: bool) -> Result<Vec<Task>> {
        let all_tasks = self.detect()?;
        let mut matches: Vec<Task> = all_tasks
            .into_iter()
            .filter(|t| t.name == task_name)
            .collect();

        if matches.is_empty() {
            // Fallback logic moved here for better encapsulation
            return Ok(Vec::new());
        }

        // 1. Filter by ecosystem if 'using' is provided
        if let Some(ecosystem_name) = using {
            matches.retain(|t| t.ecosystem.matches(ecosystem_name));

            if matches.is_empty() {
                anyhow::bail!("No task '{task_name}' found for ecosystem '{ecosystem_name}'");
            }
        }

        // 2. Filter by .omg.toml mapping
        if let Some(preferred_ecosystem) = self.config.scripts.get(task_name)
            && matches
                .iter()
                .any(|task| task.ecosystem.matches(preferred_ecosystem))
        {
            matches.retain(|task| task.ecosystem.matches(preferred_ecosystem));
        }

        // 3. If --all, return all matches
        if all {
            return Ok(matches);
        }

        // 4. If multiple matches, resolve ambiguity
        if matches.len() > 1 {
            // Sort by priority
            matches.sort_by_key(|m| std::cmp::Reverse(m.ecosystem.priority()));

            // If priorities are different, and the first one is higher than second, prefer it
            if matches[0].ecosystem.priority() > matches[1].ecosystem.priority() {
                return Ok(vec![matches.swap_remove(0)]);
            }

            // Otherwise, interactive selection
            let items: Vec<String> = matches
                .iter()
                .map(|t| format!("{} (via {})", t.ecosystem, t.source))
                .collect();

            if !console::user_attended() {
                anyhow::bail!(
                    "Task '{task_name}' exists in multiple ecosystems; rerun with --using <ecosystem>"
                );
            }
            println!(
                "{} Found '{}' in multiple ecosystems:",
                style::runtime("OMG"),
                task_name
            );
            let selection = Select::with_theme(&ColorfulTheme::default())
                .with_prompt("Which one did you mean?")
                .items(&items)
                .default(0)
                .interact()?;

            return Ok(vec![matches.swap_remove(selection)]);
        }

        Ok(matches)
    }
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
/// Task resolution order:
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

/// Validate an executable command spawned argv-directly (no shell).
fn validate_executable_command(cmd: &str) -> anyhow::Result<()> {
    if cmd.is_empty() {
        anyhow::bail!("Command must not be empty");
    }
    if let Some(c) = cmd.chars().find(|c| c.is_control()) {
        anyhow::bail!("Invalid control character {c:?} in command");
    }
    Ok(())
}

fn confirm_interactively(prompt: &str) -> Result<bool> {
    if !console::user_attended() {
        anyhow::bail!(
            "Interactive confirmation required: {prompt} Install the dependency manually or rerun from an attended terminal."
        );
    }
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(true)
        .interact()
        .context("Failed to read interactive confirmation")
}

fn run_async<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send,
    T: Send,
{
    if let Ok(_handle) = tokio::runtime::Handle::try_current() {
        // We're inside an async context. `block_in_place` PANICS on a
        // current-thread runtime (the production flavor), so instead isolate
        // this work on a dedicated thread with its own runtime — the same
        // pattern privilege.rs uses for elevation from async contexts.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(future)
                })
                .join()
                .map_err(|_| anyhow::anyhow!("async task worker panicked"))?
        })
    } else {
        // No runtime exists, create a minimal one
        // Use current_thread for sync operations - faster startup than multi_thread
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(future)
    }
}

/// Generic runtime installation helper - DRY implementation for all runtimes
///
/// Handles version normalization, installation check, and interactive prompting.
macro_rules! ensure_runtime_impl {
    ($runtime_name:expr, $normalized:expr, $manager:expr) => {{
        let normalized = $normalized;
        let installed = $manager
            .list_installed()
            .with_context(|| format!("Failed to list installed {} versions", $runtime_name))?;

        if installed
            .iter()
            .any(|version| runtime_version_satisfies(version, &normalized))
        {
            return Ok(normalized);
        }

        let prompt = format!(
            "{} '{}' is missing. Install now?",
            $runtime_name, normalized
        );
        if confirm_interactively(&prompt)? {
            run_async($manager.install(&normalized))?;
            Ok(normalized)
        } else {
            anyhow::bail!("{} setup cancelled", $runtime_name)
        }
    }};
}

fn ensure_python_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::PythonManager::new();
    ensure_runtime_impl!(
        "Python",
        version.trim_start_matches('v').to_string(),
        manager
    )
}

fn ensure_go_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::GoManager::new();
    ensure_runtime_impl!("Go", version.trim_start_matches('v').to_string(), manager)
}

fn ensure_ruby_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::RubyManager::new();
    ensure_runtime_impl!("Ruby", version.trim_start_matches('v').to_string(), manager)
}

fn ensure_java_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::JavaManager::new();
    ensure_runtime_impl!("Java", version.trim().to_string(), manager)
}

fn detect_js_package_manager(current_dir: &std::path::Path) -> Result<Option<String>> {
    let path = current_dir.join("package.json");
    let Some(content) = read_optional_file(&path)? else {
        return Ok(None);
    };
    let pkg: PackageJson = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;

    if let Some(package_manager) = pkg.package_manager {
        return parse_package_manager_name(&package_manager).map(Some);
    }

    if current_dir.join("bun.lockb").exists() {
        return Ok(Some("bun".to_string()));
    }
    if current_dir.join("pnpm-lock.yaml").exists() {
        return Ok(Some("pnpm".to_string()));
    }
    if current_dir.join("yarn.lock").exists() {
        return Ok(Some("yarn".to_string()));
    }
    if current_dir.join("package-lock.json").exists()
        || current_dir.join("npm-shrinkwrap.json").exists()
    {
        return Ok(Some("npm".to_string()));
    }

    Ok(Some("npm".to_string()))
}

fn detect_js_runtime(current_dir: &std::path::Path) -> Result<Option<(String, String)>> {
    let Some(package_manager) = detect_js_package_manager(current_dir)? else {
        return Ok(None);
    };
    let runtime = if package_manager == "bun" {
        "bun"
    } else {
        "node"
    };
    let default_version = if runtime == "bun" { "latest" } else { "lts" };
    Ok(Some((runtime.to_string(), default_version.to_string())))
}

#[derive(Deserialize)]
struct PackageJson {
    #[serde(rename = "packageManager")]
    package_manager: Option<String>,
    scripts: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct DenoJson {
    tasks: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct ComposerJson {
    scripts: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct PyProject {
    tool: Option<Tool>,
}

#[derive(Deserialize)]
struct Tool {
    poetry: Option<Poetry>,
}

#[derive(Deserialize)]
struct Poetry {
    scripts: Option<HashMap<String, String>>,
}

fn command_environment(command: &Command) -> Result<HashMap<String, String>> {
    let mut effective: HashMap<String, String> = std::env::vars().collect();
    for (key, value) in command.get_envs() {
        let key = key.to_str().context("Environment name is not UTF-8")?;
        if let Some(value) = value {
            effective.insert(
                key.to_string(),
                value
                    .to_str()
                    .context("Environment value is not UTF-8")?
                    .to_string(),
            );
        } else {
            effective.remove(key);
        }
    }
    Ok(effective)
}

fn apply_resolved_environment(
    command: &mut Command,
    resolved: &crate::config::mise_env::ResolvedEnv,
) -> Result<()> {
    let mut effective = command_environment(command)?;
    if !resolved.path_additions.is_empty() {
        effective =
            crate::config::mise_env::with_path_overlay(&effective, &resolved.path_additions);
        if let Some(path) = effective.get("PATH") {
            command.env("PATH", path);
        }
    }
    for (key, value) in &resolved.set {
        command.env(key, value);
        effective.insert(key.clone(), value.clone());
    }
    for key in &resolved.unset {
        command.env_remove(key);
        effective.remove(key);
    }
    #[cfg(unix)]
    for script in &resolved.sources {
        let sourced = crate::config::mise_env::eval_sourced_file(script, &effective)?;
        for (key, value) in sourced.set {
            command.env(&key, &value);
            effective.insert(key, value);
        }
        for key in sourced.unset {
            command.env_remove(&key);
            effective.remove(&key);
        }
    }
    #[cfg(not(unix))]
    anyhow::ensure!(
        resolved.sources.is_empty(),
        "_.source scripts require a Unix shell"
    );
    Ok(())
}

fn execute_native_mise_task(directory: &Path, name: &str, extra_args: &[String]) -> Result<()> {
    // Use one fresh declaration snapshot for both commands and env.
    // Validate the entire graph before any dependency can execute.
    let declarations = load_native_mise_tasks(directory)?;
    let plan = crate::config::mise_tasks::plan(&declarations, name)?;
    for native in plan {
        if native.runs.is_empty() {
            continue;
        }
        let args = vec!["-c".to_string(), native.script(), native.name.clone()];
        let forwarded = if native.name == name { extra_args } else { &[] };
        execute_process_in(
            "sh",
            &args,
            forwarded,
            Some(&native.env),
            directory,
            &native.directory,
            &native.root,
        )
        .with_context(|| format!("Mise task {:?} failed", native.name))?;
    }
    Ok(())
}

fn load_native_mise_tasks(
    directory: &Path,
) -> Result<std::collections::BTreeMap<String, crate::config::mise_tasks::NativeTask>> {
    let selection = std::env::var("MISE_ENV")
        .ok()
        .map(|value| ("MISE_ENV".to_owned(), value))
        .into_iter()
        .collect();
    let documents = crate::config::mise_config::load(directory, &selection)?;
    crate::config::mise_tasks::parse(&documents)
}

fn execute_process(
    cmd: &str,
    args: &[String],
    extra_args: &[String],
    task_env: Option<&crate::config::mise_env::MiseEnv>,
) -> Result<()> {
    let directory = std::env::current_dir()?;
    execute_process_in(
        cmd, args, extra_args, task_env, &directory, &directory, &directory,
    )
}

fn execute_process_in(
    cmd: &str,
    args: &[String],
    extra_args: &[String],
    task_env: Option<&crate::config::mise_env::MiseEnv>,
    current_dir: &Path,
    working_dir: &Path,
    task_root: &Path,
) -> Result<()> {
    // Project selection remains tied to the invocation directory. Each task
    // gets its own cwd and declaring root without changing process-global cwd.
    anyhow::ensure!(
        working_dir.is_dir(),
        "Task directory does not exist: {}",
        working_dir.display()
    );
    // Parallel tasks share one terminal and one managed-runtime store. Keep
    // prompts and runtime/corepack installation inside a single setup owner,
    // then release the lock before running the actual task processes.
    let setup_guard = lock_task_setup();
    if let Some(toolchain_file) = find_rust_toolchain_file(current_dir) {
        // Only rustup proxy executables honor rust-toolchain files. A distro
        // rustc/cargo on PATH must not silently bypass the project pin.
        if !rustup_controls_system_rust() {
            let rust_manager = RustManager::new();
            let request = RustManager::parse_toolchain_file(&toolchain_file)?;
            let status = rust_manager.toolchain_status(&request)?;

            if status.needs_install
                || !status.missing_components.is_empty()
                || !status.missing_targets.is_empty()
            {
                let prompt = format!("Rust toolchain '{}' is missing. Install now?", status.name);
                if confirm_interactively(&prompt)? {
                    run_async(rust_manager.ensure_toolchain(&request))?;
                } else {
                    anyhow::bail!("Rust toolchain setup cancelled");
                }
            }
        }
        // Runtime selection below still requires reviewed managed bytes when
        // rustup owns PATH; do not silently install a competing toolchain here.
    }
    let mut versions = hooks::detect_versions(current_dir)?;
    if let Some((runtime, default_version)) = detect_js_runtime(current_dir)? {
        versions.entry(runtime).or_insert(default_version);
    }
    ensure_js_package_manager(cmd)?;
    // Resolve all required runtimes. Sequential processing is required because
    // individual resolvers may ask the user to confirm an installation.
    let runtime_resolvers: &[(&str, fn(&str) -> Result<String>)] = &[
        ("node", ensure_node_runtime),
        ("bun", ensure_bun_runtime),
        ("python", ensure_python_runtime),
        ("go", ensure_go_runtime),
        ("ruby", ensure_ruby_runtime),
        ("java", ensure_java_runtime),
    ];

    for (runtime_name, resolver) in runtime_resolvers {
        if let Some(version) = versions.get(*runtime_name).cloned() {
            let resolved = resolver(&version)?;
            versions.insert((*runtime_name).to_string(), resolved);
        }
    }
    let mut selected_paths = hooks::selected_runtime_paths(&versions)?;
    for runtime in versions.keys() {
        anyhow::ensure!(
            !crate::runtimes::SUPPORTED_RUNTIMES.contains(&runtime.as_str())
                || selected_paths
                    .iter()
                    .any(|(selected, _)| selected == runtime),
            "Requested {runtime} has no selected installation with advisory authority; run omg use {runtime} <version> before this task"
        );
    }
    let mut runtime_admissions = Vec::with_capacity(selected_paths.len());
    let mut path_additions = Vec::with_capacity(selected_paths.len());
    for (runtime, bin_path) in &selected_paths {
        runtime_admissions.push(crate::runtimes::security::admit_selected_path(
            runtime,
            bin_path,
            crate::runtimes::security::ReviewMode::FreshAttended,
        )?);
        path_additions.push(bin_path.display().to_string());
    }

    // Auto-activate python virtual environment if present
    // Check for .venv or venv in current directory
    let venv_path = [".venv", "venv"]
        .into_iter()
        .map(|name| current_dir.join(name))
        .find(|path| path.exists());

    let mut command = Command::new(cmd);
    command.current_dir(working_dir);
    // SECURITY: cmd is spawned argv-directly (no shell), so metacharacters are
    // inert. Reject only what makes an executable path unusable: emptiness and
    // control characters (including NUL). Package-name rules would wrongly
    // reject legitimate relative-path tools like `./gradlew` or `./mvnw`.
    validate_executable_command(cmd)?;

    // Arguments are passed directly to `Command::args` without a shell.
    // Preserve metacharacters verbatim for filters, regular expressions, and
    // literal values such as `$HOME`.

    command.args(args);
    command.args(extra_args);

    // Inject virtual env
    if let Some(venv) = &venv_path {
        let bin_path = venv.join("bin");
        if bin_path.is_dir() {
            let selected = selected_paths
                .iter()
                .find(|(runtime, _)| runtime == "python");
            let base = validate_venv_python(venv, selected.map(|(_, bin)| bin.as_path()))?;
            runtime_admissions.push(crate::runtimes::security::admit_selected_path(
                "python",
                &base,
                crate::runtimes::security::ReviewMode::FreshAttended,
            )?);
            if selected.is_none() {
                selected_paths.push(("python".to_owned(), base));
            }
            // Prepend venv/bin to path additions (higher priority)
            path_additions.insert(0, bin_path.display().to_string());

            // Set VIRTUAL_ENV
            command.env("VIRTUAL_ENV", venv.display().to_string());
            // Unset PYTHONHOME if set, to ensure venv is used correctly
            command.env_remove("PYTHONHOME");
        }
    }

    // mise `[env]` parity (strict: tasks fail closed on missing files and
    // unmet `required` entries). Resolved against the tool-augmented PATH so
    // `tools = true` entries see their final value; `_.path` dirs slot after
    // the tool bin dirs above.
    let base_env = command_environment(&command)?;
    let overlaid = crate::config::mise_env::with_path_overlay(&base_env, &path_additions);
    let mise_env = crate::config::mise_env::load_mise_env_chain(
        current_dir,
        &overlaid,
        crate::config::mise_env::Strictness::Strict,
    )?;

    if !path_additions.is_empty()
        && let Some(new_path) = overlaid.get("PATH")
    {
        command.env("PATH", new_path);
    }

    apply_resolved_environment(&mut command, &mise_env)?;

    if let Some(parsed) = task_env {
        let effective = command_environment(&command)?;
        let resolved = crate::config::mise_env::resolve_task_env(parsed, &effective, task_root)?;
        apply_resolved_environment(&mut command, &resolved)?;
    }

    if let Some(venv) = venv_path.as_ref().filter(|path| path.join("bin").is_dir()) {
        let selected = selected_paths
            .iter()
            .find(|(runtime, _)| runtime == "python");
        validate_venv_python(venv, selected.map(|(_, bin)| bin.as_path()))?;
    }
    if let Some((executable, argv0, admission)) =
        admitted_runtime_for_command(&command, &selected_paths, venv_path.as_deref())?
    {
        let mut pinned = Command::new(executable);
        #[cfg(unix)]
        if let Some(argv0) = argv0 {
            use std::os::unix::process::CommandExt as _;
            pinned.arg0(argv0);
        }
        #[cfg(not(unix))]
        anyhow::ensure!(
            argv0.is_none(),
            "Virtualenv invocation requires Unix argument support"
        );
        pinned.args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            pinned.current_dir(directory);
        }
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                pinned.env(key, value);
            } else {
                pinned.env_remove(key);
            }
        }
        command = pinned;
        runtime_admissions.push(admission);
    }
    for admission in &runtime_admissions {
        admission.verify_before_execution()?;
    }
    drop(setup_guard);
    let status = command
        .status()
        .with_context(|| format!("Failed to execute '{cmd}'"))?;

    if !status.success() {
        anyhow::bail!("Task failed with exit code: {:?}", status.code());
    }

    Ok(())
}

fn admitted_runtime_for_command(
    command: &Command,
    selected_paths: &[(String, PathBuf)],
    venv: Option<&Path>,
) -> Result<
    Option<(
        PathBuf,
        Option<PathBuf>,
        crate::runtimes::security::RuntimeAdmission,
    )>,
> {
    let name = command
        .get_program()
        .to_str()
        .context("Task command is not UTF-8")?;
    // Explicit scripts and paths remain intentional user commands.
    if Path::new(name).components().count() != 1 || name.contains(['/', '\\']) {
        return Ok(None);
    }
    let runtime = match name {
        "node" | "nodejs" => "node",
        "python" | "python3" => "python",
        "rustc" | "cargo" => "rust",
        "java" | "javac" => "java",
        "erl" | "erlc" => "erlang",
        "swift" | "swiftc" => "swift",
        "go" | "ruby" | "bun" | "pi" | "deno" | "zig" | "dotnet" | "php" => name,
        _ => return Ok(None),
    };
    let environment = command_environment(command)?;
    let directory = command
        .get_current_dir()
        .context("Task runtime executable has no working directory")?;
    let resolved =
        which::which_in(name, environment.get("PATH"), directory).with_context(|| {
            format!("Task runtime executable {name} is missing from its final PATH")
        })?;
    let mut executable = resolved.canonicalize()?;
    let selected = selected_paths
        .iter()
        .find(|(selected, _)| selected == runtime)
        .map(|(_, bin)| bin.as_path());
    let mut binary_dir = resolved
        .parent()
        .context("Task runtime executable has no containing directory")?
        .canonicalize()?;
    let copied_venv = if runtime == "python"
        && let Some(venv) = venv
        && venv.join("bin").is_dir()
        && binary_dir == venv.join("bin").canonicalize()?
    {
        let base = validate_venv_python(venv, selected)?;
        let original = [name, "python3", "python"]
            .into_iter()
            .map(|name| base.join(name))
            .find(|path| path.is_file())
            .context("Task runtime executable has no reviewed virtualenv base")?
            .canonicalize()?;
        let runtime_root = base
            .parent()
            .context("Task virtualenv base has no reviewed runtime root")?;
        anyhow::ensure!(
            original.starts_with(runtime_root),
            "Task virtualenv base Python executable escapes its reviewed runtime"
        );
        anyhow::ensure!(
            crate::core::paths::same_executable_file(&executable, &original)
                || crate::runtimes::security::file_digest(&executable, 512 * 1024 * 1024)?.0
                    == crate::runtimes::security::file_digest(&original, 512 * 1024 * 1024)?.0,
            "Task runtime executable differs from its reviewed virtualenv base"
        );
        executable = original;
        binary_dir = base;
        true
    } else {
        false
    };
    if let Some(selected) = selected
        && !copied_venv
    {
        let expected = selected.join(if name == "nodejs" { "node" } else { name });
        anyhow::ensure!(
            crate::core::paths::same_executable_file(&executable, &expected),
            "Task runtime executable {name} differs from the selected reviewed {runtime}; adjust task PATH or select that runtime explicitly"
        );
        binary_dir = selected.canonicalize()?;
    }
    let admission = crate::runtimes::security::admit_selected_path(
        runtime,
        &binary_dir,
        crate::runtimes::security::ReviewMode::FreshAttended,
    )
    .with_context(|| format!("Task runtime executable {name} lacks managed advisory authority"))?;
    admission.verify_before_execution()?;
    // Keep virtualenv discovery in argv[0] while the kernel executes the
    // reviewed base, independently of later replacement of the venv entry.
    Ok(Some((
        executable,
        copied_venv.then_some(resolved),
        admission,
    )))
}

fn validate_venv_python(venv: &Path, selected: Option<&Path>) -> Result<PathBuf> {
    let config = read_optional_file(&venv.join("pyvenv.cfg"))?.context(
        "Virtualenv has no base interpreter metadata; recreate it from a reviewed OMG Python",
    )?;
    let mut homes = config.lines().filter_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "home").then_some(value.trim())
    });
    let home = Path::new(homes.next().context("Virtualenv has no base Python home")?);
    anyhow::ensure!(
        home.is_absolute() && homes.next().is_none(),
        "Virtualenv base Python home is invalid or ambiguous"
    );
    let base = home
        .canonicalize()
        .context("Virtualenv base Python is unavailable")?;
    if let Some(selected) = selected {
        anyhow::ensure!(
            base == selected.canonicalize()?,
            "Virtualenv base differs from the selected reviewed Python; recreate the virtualenv with that version"
        );
    }
    let interpreter = ["python3", "python"]
        .into_iter()
        .map(|name| venv.join("bin").join(name))
        .find(|path| path.is_file())
        .context("Virtualenv Python interpreter is missing")?
        .canonicalize()?;
    let original = ["python3", "python"]
        .into_iter()
        .map(|name| base.join(name))
        .find(|path| path.is_file())
        .context("Virtualenv base Python interpreter is missing")?
        .canonicalize()?;
    anyhow::ensure!(
        crate::core::paths::same_executable_file(&interpreter, &original)
            || crate::runtimes::security::file_digest(&interpreter, 512 * 1024 * 1024)?.0
                == crate::runtimes::security::file_digest(&original, 512 * 1024 * 1024)?.0,
        "Virtualenv interpreter differs from its reviewed base Python; recreate the virtualenv"
    );
    Ok(base)
}

fn rustup_controls_system_rust() -> bool {
    let Ok(rustup) = which::which("rustup") else {
        return false;
    };
    ["rustc", "cargo"].into_iter().all(|command| {
        which::which(command)
            .is_ok_and(|executable| crate::core::paths::same_executable_file(&rustup, &executable))
    })
}

fn find_rust_toolchain_file(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        let rust_toml = dir.join("rust-toolchain.toml");
        if rust_toml.exists() {
            return Some(rust_toml);
        }
        let rust_plain = dir.join("rust-toolchain");
        if rust_plain.exists() {
            return Some(rust_plain);
        }
        current = dir.parent();
    }
    None
}

fn ensure_node_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // A system executable is usable only when its reported version satisfies
    // the project pin. Merely finding `node` used to bypass the pin entirely.
    if system_runtime_satisfies("node", normalized) {
        return Ok(normalized.to_string());
    }

    // Check OMG-managed Node
    let node_manager = NodeManager::new();
    let installed = node_manager
        .list_installed()
        .context("Failed to list installed Node.js versions")?;
    if installed
        .iter()
        .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        return Ok(normalized.to_string());
    }

    // Check nvm-managed Node
    if let Some(nvm_version) = nvm_resolve_version(normalized)? {
        return Ok(nvm_version);
    }

    let prompt = format!("Node.js '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(node_manager.resolve_alias(normalized))?;
        run_async(node_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Node.js setup cancelled");
    }
}

fn ensure_bun_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // Check the executable's version instead of treating any Bun on PATH as
    // a match for the project's pin.
    if system_runtime_satisfies("bun", normalized) {
        return Ok(normalized.to_string());
    }

    // Check OMG-managed Bun
    let bun_manager = BunManager::new();
    let installed = bun_manager
        .list_installed()
        .context("Failed to list installed Bun versions")?;
    if installed
        .iter()
        .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        return Ok(normalized.to_string());
    }

    let prompt = format!("Bun '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(bun_manager.resolve_alias(normalized))?;
        run_async(bun_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Bun setup cancelled");
    }
}

fn system_runtime_satisfies(command: &str, requested: &str) -> bool {
    let Some(executable) = which::which(command)
        .ok()
        .and_then(|path| path.canonicalize().ok())
    else {
        return false;
    };
    let checked = executable
        .parent()
        .context("Runtime executable has no containing directory")
        .and_then(|binary_dir| {
            crate::runtimes::security::admit_selected_path(
                command,
                binary_dir,
                crate::runtimes::security::ReviewMode::CachedOnly,
            )
        })
        .and_then(|admission| {
            admission.verify_before_execution()?;
            Ok(admission)
        });
    let Ok(_admission) = checked else {
        return false;
    };
    let Ok(output) = Command::new(executable).arg("--version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    if is_floating_runtime_request(requested) {
        return true;
    }
    let Ok(actual) = std::str::from_utf8(&output.stdout) else {
        return false;
    };
    runtime_version_satisfies(actual.trim().trim_start_matches('v'), requested)
}

fn is_floating_runtime_request(requested: &str) -> bool {
    let requested = requested.trim_start_matches('v');
    matches!(requested, "latest" | "lts") || requested.starts_with("lts/")
}

fn runtime_version_satisfies(actual: &str, requested: &str) -> bool {
    let Ok(actual) = Version::parse(actual.trim_start_matches('v')) else {
        return false;
    };
    let requested = requested.trim_start_matches('v');
    if is_floating_runtime_request(requested) {
        return true;
    }
    VersionReq::parse(requested).is_ok_and(|requirement| requirement.matches(&actual))
}

fn nvm_resolve_version(version: &str) -> Result<Option<String>> {
    let nvm_dir = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")));
    let Some(nvm_dir) = nvm_dir else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(&nvm_dir, version)? {
        Some(alias) => alias,
        None => version.to_string(),
    };
    let normalized = resolved.trim_start_matches('v');
    let bin_path = nvm_dir
        .join("versions/node")
        .join(format!("v{normalized}"))
        .join("bin");
    // An empty or partially installed bin directory cannot satisfy a runtime
    // requirement. Check this exact executable without falling back to PATH.
    Ok(which::which(bin_path.join("node"))
        .is_ok()
        .then(|| normalized.to_string()))
}

fn resolve_nvm_alias(nvm_dir: &std::path::Path, alias: &str) -> Result<Option<String>> {
    crate::core::runtime_resolver::resolve_nvm_alias(nvm_dir, alias)
}

fn parse_package_manager_name(value: &str) -> Result<String> {
    let trimmed = value.trim();
    anyhow::ensure!(!trimmed.is_empty(), "packageManager must not be empty");
    let (name, version) = trimmed.rsplit_once('@').unwrap_or((trimmed, ""));
    let name = name.trim().to_ascii_lowercase();
    anyhow::ensure!(
        matches!(name.as_str(), "npm" | "pnpm" | "yarn" | "bun"),
        "Unsupported packageManager {value:?}; expected npm, pnpm, yarn, or bun"
    );
    if trimmed.contains('@') {
        anyhow::ensure!(
            !version.trim().is_empty(),
            "packageManager {value:?} has an empty version"
        );
    }
    Ok(name)
}

fn ensure_js_package_manager(command: &str) -> Result<()> {
    let command = command.to_lowercase();
    if command != "pnpm" && command != "yarn" {
        return Ok(());
    }

    if find_in_path(&command).is_some() {
        return Ok(());
    }

    if find_in_path("corepack").is_none() {
        anyhow::bail!(
            "{command} is missing and corepack is unavailable. Install {command} or enable corepack."
        );
    }

    anyhow::bail!(
        "{command} is missing. Install it through the reviewed npm tool path: omg tool install {command}. Automatic corepack bootstrap cannot establish package advisory or signature admission."
    )
}

// Runtime resolution functions moved to core::runtime_resolver module

fn is_ignored_watch_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some(
                "target"
                    | "node_modules"
                    | ".git"
                    | "dist"
                    | "build"
                    | "out"
                    | ".next"
                    | "coverage"
                    | "__pycache__"
            )
        )
    })
}

/// Run a task in watch mode - re-run on file changes
///
/// Synchronous and blocking by design: the process lives in the watch loop.
pub fn run_task_watch(task_name: &str, extra_args: &[String]) -> Result<()> {
    use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc::channel;
    use std::time::Duration;

    println!(
        "{} Watch mode: {} (Ctrl+C to stop)\n",
        style::runtime("OMG"),
        style::package(task_name)
    );

    // Initial run; surface failures in watch mode instead of discarding them.
    if let Err(error) = run_task(task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }

    // Set up file watcher. Events under build-artifact/VCS directories are
    // dropped: without this filter, watching a project root turns `target/`
    // writes from the triggered task itself into an event storm and a
    // self-sustaining rebuild loop.
    let (tx, rx) = channel();
    let mut watcher = RecommendedWatcher::new(
        move |res: std::result::Result<notify::Event, notify::Error>| {
            if let Ok(event) = res {
                // Mixed-path events (for example a rename from source into an
                // output directory) still matter when any path is outside the
                // ignored trees.
                let ignored = !event.paths.is_empty()
                    && event.paths.iter().all(|path| is_ignored_watch_path(path));
                if !ignored {
                    let _ = tx.send(event);
                }
            }
        },
        Config::default().with_poll_interval(Duration::from_millis(500)),
    )?;

    let current_dir = std::env::current_dir()?;

    // Watch conventional source directories. Only when none exist do we fall
    // back to the project root (with the noise filter above as protection).
    let watch_dirs = ["src", "lib", "app", "pages", "components", "tests"];
    let mut watched_any = false;
    for dir in watch_dirs {
        let path = current_dir.join(dir);
        if !path.exists() {
            continue;
        }
        match watcher.watch(&path, RecursiveMode::Recursive) {
            Ok(()) => watched_any = true,
            Err(error) => {
                eprintln!(
                    "{} Failed to watch {}: {error}",
                    style::caution("!"),
                    path.display()
                );
            }
        }
    }
    if !watched_any {
        watcher
            .watch(&current_dir, RecursiveMode::Recursive)
            .map_err(|error| {
                anyhow::anyhow!("Failed to watch {}: {error}", current_dir.display())
            })?;
    }

    println!("  {} Watching for changes...\n", style::dim("→"));

    process_watch_events(&rx, Duration::from_millis(300), || {
        rerun_task_in_watch(task_name, extra_args);
    });
    Ok(())
}

fn process_watch_events<T>(
    receiver: &std::sync::mpsc::Receiver<T>,
    debounce: std::time::Duration,
    mut rerun: impl FnMut(),
) {
    while receiver.recv().is_ok() {
        // Wait for a quiet debounce window, resetting it for every new event.
        // Events queued while the task runs become one subsequent batch rather
        // than one rerun per stale event.
        let disconnected = loop {
            match receiver.recv_timeout(debounce) {
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break false,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break true,
            }
        };
        rerun();
        if disconnected {
            break;
        }
    }
}

fn rerun_task_in_watch(task_name: &str, extra_args: &[String]) {
    println!(
        "\n{} File changed, re-running {}...\n",
        style::caution("→"),
        style::accent(task_name)
    );
    if let Err(error) = run_task(task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }
}

const MAX_PARALLEL_TASKS: usize = 16;

fn parse_parallel_task_names(tasks: &str) -> Result<Vec<String>> {
    let task_names = tasks
        .split(',')
        .map(str::trim)
        .map(str::to_string)
        .collect::<Vec<_>>();
    if task_names.iter().any(String::is_empty) {
        anyhow::bail!("Parallel task names must not be empty");
    }
    if task_names.len() > MAX_PARALLEL_TASKS {
        anyhow::bail!(
            "At most {MAX_PARALLEL_TASKS} parallel tasks are allowed (received {})",
            task_names.len()
        );
    }
    Ok(task_names)
}

async fn run_on_blocking_worker<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("Task worker panicked")?
}

/// Run multiple tasks in parallel (comma-separated task names).
pub async fn run_tasks_parallel(tasks_str: &str, extra_args: &[String]) -> Result<()> {
    let mut task_names = parse_parallel_task_names(tasks_str)?;

    if task_names.len() == 1 {
        let task = task_names
            .pop()
            .context("Single parallel task was unexpectedly missing")?;
        let args = extra_args.to_vec();
        return run_on_blocking_worker(move || run_task(&task, &args)).await;
    }

    println!(
        "{} Running {} tasks in parallel: {}\n",
        style::runtime("OMG"),
        task_names.len(),
        style::package(&task_names.join(", "))
    );

    let handles: Vec<_> = task_names
        .into_iter()
        .map(|task| {
            let args = extra_args.to_vec();
            tokio::task::spawn_blocking(move || {
                let result = run_task(&task, &args);
                (task, result)
            })
        })
        .collect();

    let mut all_success = true;
    for handle in handles {
        match handle.await {
            Ok((task, Ok(()))) => {
                println!("  {} Task '{}' completed", style::positive("✓"), task);
            }
            Ok((task, Err(e))) => {
                println!("  {} Task '{}' failed: {}", style::negative("✗"), task, e);
                all_success = false;
            }
            Err(e) => {
                println!("  {} Task panicked: {}", style::negative("✗"), e);
                all_success = false;
            }
        }
    }

    if all_success {
        println!("\n{}", style::positive("All tasks completed successfully!"));
        Ok(())
    } else {
        anyhow::bail!("Some tasks failed")
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    #[cfg(unix)]
    #[test]
    fn task_runtime_cannot_be_replaced_by_final_environment_paths() {
        const NAME: &str =
            "core::task_runner::tests::task_runtime_cannot_be_replaced_by_final_environment_paths";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let owner = tempfile::tempdir().unwrap();
        let data = owner.path().join("data");
        let config = owner.path().join("config");
        let runtime = data.join("versions/node/24.22.3");
        let bin = runtime.join("bin");
        let alternate = owner.path().join("alternate");
        let reviewed_marker = owner.path().join("reviewed");
        let alternate_marker = owner.path().join("unreviewed");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir(&config).unwrap();
        fs::create_dir(&alternate).unwrap();
        for (path, program) in [
            (
                bin.join("node"),
                format!(
                    "#!/bin/sh\nif [ \"${{1:-}}\" = --version ]; then printf 'v24.22.3\\n'; else [ \"${{KEPT:-}}\" = task-value ] || exit 9; printf reviewed > '{}'; fi\n",
                    reviewed_marker.display()
                ),
            ),
            (
                alternate.join("node"),
                format!(
                    "#!/bin/sh\nprintf unreviewed > '{}'\n",
                    alternate_marker.display()
                ),
            ),
        ] {
            fs::write(&path, program).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(owner.path().join(".node-version"), "24.22.3\n").unwrap();
        let script = owner.path().join("explicit-script");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf explicit > '{}'\n",
                alternate_marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let system_path = format!("{}:/usr/bin:/bin", bin.display());
        temp_env::with_vars(
            [
                ("PATH", Some(std::ffi::OsStr::new(&system_path))),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
            ],
            || {
                drop(
                    crate::runtimes::security::fixture_prepare(
                        "node", "24.22.3", &runtime, &runtime,
                    )
                    .unwrap(),
                );
                let path = format!("{}:/usr/bin:/bin", alternate.display());
                fs::write(
                    owner.path().join("overlay.sh"),
                    format!("export PATH='{path}'\n"),
                )
                .unwrap();
                let overlays = [
                    format!("[env]\nPATH = '{path}'\n"),
                    "[env._]\npath = ['alternate']\n".to_owned(),
                    "[env._]\nsource = 'overlay.sh'\n".to_owned(),
                ];
                for overlay in &overlays {
                    let document: toml::Value = toml::from_str(overlay).unwrap();
                    let parsed =
                        crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
                    let error = execute_process_in(
                        "node",
                        &[],
                        &[],
                        Some(&parsed),
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("task environment must not replace the admitted Node");
                    assert!(
                        format!("{error:#}").contains("Task runtime executable"),
                        "{error:#}"
                    );
                    assert!(
                        !alternate_marker.exists(),
                        "task environment executed unreviewed Node"
                    );
                    assert!(!reviewed_marker.exists());
                }
                for overlay in &overlays {
                    fs::write(owner.path().join("mise.toml"), overlay).unwrap();
                    let error = execute_process_in(
                        "node",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("project environment must not replace the admitted Node");
                    assert!(
                        format!("{error:#}").contains("Task runtime executable"),
                        "{error:#}"
                    );
                    assert!(
                        !alternate_marker.exists(),
                        "project environment executed unreviewed Node"
                    );
                    fs::remove_file(owner.path().join("mise.toml")).unwrap();
                }
                let document: toml::Value = toml::from_str(&format!(
                    "[env]\nPATH = '{system_path}'\nKEPT = 'task-value'\n"
                ))
                .unwrap();
                let parsed =
                    crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
                execute_process_in(
                    "node",
                    &[],
                    &[],
                    Some(&parsed),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .unwrap();
                assert_eq!(fs::read(&reviewed_marker).unwrap(), b"reviewed");
                let missing: toml::Value = toml::from_str(&format!(
                    "[env]\nPATH = '{}'\n",
                    owner.path().join("missing-bin").display(),
                ))
                .unwrap();
                let missing =
                    crate::config::mise_env::parse_mise_env(&missing, owner.path()).unwrap();
                let error = execute_process_in(
                    "node",
                    &[],
                    &[],
                    Some(&missing),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("missing final runtime must not fall back to ambient PATH");
                assert!(format!("{error:#}").contains("missing from its final PATH"));
                fs::remove_file(owner.path().join(".node-version")).unwrap();
                let document: toml::Value = toml::from_str(&overlays[0]).unwrap();
                let parsed =
                    crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
                for name in [
                    "node", "nodejs", "python", "python3", "rustc", "cargo", "java", "javac",
                    "erl", "erlc", "swift", "swiftc", "go", "ruby", "bun", "pi", "deno", "zig",
                    "dotnet", "php",
                ] {
                    let executable = alternate.join(name);
                    fs::write(
                        &executable,
                        format!(
                            "#!/bin/sh\nprintf unreviewed > '{}'\n",
                            alternate_marker.display(),
                        ),
                    )
                    .unwrap();
                    fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
                    let error = execute_process_in(
                        name,
                        &[],
                        &[],
                        Some(&parsed),
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err(
                        "unpinned runtime or alias still requires managed advisory authority",
                    );
                    assert!(
                        format!("{error:#}").contains("lacks managed advisory authority"),
                        "{name}: {error:#}"
                    );
                    assert!(
                        !alternate_marker.exists(),
                        "unreviewed runtime alias {name} executed"
                    );
                }
                let ordinary = alternate.join("omg-ordinary-fixture");
                fs::write(
                    &ordinary,
                    format!(
                        "#!/bin/sh\nprintf ordinary > '{}'\n",
                        alternate_marker.display(),
                    ),
                )
                .unwrap();
                fs::set_permissions(ordinary, fs::Permissions::from_mode(0o755)).unwrap();
                execute_process_in(
                    "omg-ordinary-fixture",
                    &[],
                    &[],
                    Some(&parsed),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .unwrap();
                assert_eq!(fs::read(&alternate_marker).unwrap(), b"ordinary");
                fs::remove_file(&alternate_marker).unwrap();
                execute_process_in(
                    script.to_str().unwrap(),
                    &[],
                    &[],
                    Some(&parsed),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .unwrap();
                assert_eq!(fs::read(&alternate_marker).unwrap(), b"explicit");
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn task_preserves_real_python_virtualenv_prefix_and_local_packages() {
        const NAME: &str = "core::task_runner::tests::task_preserves_real_python_virtualenv_prefix_and_local_packages";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        let owner = tempfile::tempdir().unwrap();
        let data = owner.path().join("data");
        let config = owner.path().join("config");
        fs::create_dir(&config).unwrap();
        #[cfg(target_os = "macos")]
        let (version, major_minor, runtime) = {
            // Apple framework images depend on their original relative library
            // layout. Extract the complete pinned relocatable distribution.
            const SIZE: u64 = 16_617_745;
            const SHA256: &str = "7f5ec658219bdb1d1142c6abab89680322166c78350a017fb0af3c869dceee41";
            let archive = PathBuf::from(
                std::env::var_os("OMG_MACOS_PYTHON_FIXTURE_ARCHIVE")
                    .expect("provision the pinned macOS CPython archive before this test"),
            );
            assert!(archive.is_absolute(), "fixture archive must be absolute");
            let (digest, size) = crate::runtimes::security::file_digest(&archive, SIZE)
                .expect("fixture archive must be a bounded regular file");
            assert_eq!((digest.as_str(), size), (SHA256, SIZE));
            let runtime = data.join("versions/python/3.13.7");
            crate::runtimes::common::extract_component_tar_gz(
                &archive,
                &runtime,
                256 * 1024 * 1024,
                &|path| crate::core::archive::stripped_archive_path(path, 1),
            )
            .expect("extract the complete authenticated relocatable CPython fixture");
            crate::runtimes::common::require_internal_runtime_binary(
                &runtime,
                std::path::Path::new("bin/python3"),
            )
            .expect("relocatable fixture must contain its Python executable");
            let output = Command::new(runtime.join("bin/python3"))
                .env_remove("PYTHONEXECUTABLE")
                .env_remove("__PYVENV_LAUNCHER__")
                .args([
                    "-I",
                    "-B",
                    "-c",
                    "import sys; print('.'.join(map(str, sys.version_info[:3])))",
                ])
                .output()
                .expect("execute the owned relocatable interpreter");
            assert!(
                output.status.success(),
                "Python identity probe failed: {output:?}"
            );
            assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "3.13.7");
            ("3.13.7".to_owned(), "3.13".to_owned(), runtime)
        };
        #[cfg(not(target_os = "macos"))]
        let (version, major_minor, runtime) = {
            let python = crate::core::privilege::root_controlled_program_path("python3").unwrap();
            const PYTHON_IDENTITY: &str = r"
import json, os, sys
image = sys.executable
assert os.path.isabs(image)
print(json.dumps(('.'.join(map(str, sys.version_info[:3])),
                  '.'.join(map(str, sys.version_info[:2])),
                  os.path.realpath(image))))
";
            let output = Command::new(&python)
                .env_remove("PYTHONEXECUTABLE")
                .env_remove("__PYVENV_LAUNCHER__")
                .args(["-I", "-B", "-c", PYTHON_IDENTITY])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "Python identity probe failed: {output:?}"
            );
            let (version, major_minor, image): (String, String, PathBuf) =
                serde_json::from_slice(&output.stdout).unwrap();
            assert!(image.is_absolute() && fs::symlink_metadata(&image).unwrap().is_file());
            let runtime = data.join("versions/python").join(&version);
            let bin = runtime.join("bin");
            fs::create_dir_all(&bin).unwrap();
            fs::copy(&image, bin.join("python3")).unwrap();
            (version, major_minor, runtime)
        };
        let bin = runtime.join("bin");
        let venv = owner.path().join(".venv");
        // Bind stock venv construction to the owned interpreter path.
        const CREATE_VENV: &str = "import sys,venv\nsys._base_executable=sys.argv[1]\nvenv.EnvBuilder(with_pip=False,symlinks=True).create(sys.argv[2])\n";
        let status = Command::new(bin.join("python3"))
            .env_remove("PYTHONEXECUTABLE")
            .env_remove("__PYVENV_LAUNCHER__")
            .args(["-B", "-c", CREATE_VENV])
            .arg(bin.join("python3"))
            .arg(&venv)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "owned Python must create the no-download virtualenv"
        );
        let venv_config = venv.join("pyvenv.cfg");
        let original_config = fs::read_to_string(&venv_config).unwrap();
        let expected_base = bin.canonicalize().unwrap();
        let actual_base = validate_venv_python(&venv, Some(&bin));
        assert_eq!(
            actual_base.as_ref().ok(),
            Some(&expected_base),
            "owned venv base mismatch with config {original_config:?}: {actual_base:#?}"
        );
        let external_base = owner.path().join("external-base");
        fs::create_dir(&external_base).unwrap();
        let wrong_config = original_config
            .lines()
            .map(|line| {
                if line.starts_with("home =") {
                    format!("home = {}", external_base.display())
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&venv_config, wrong_config).unwrap();
        let error = validate_venv_python(&venv, Some(&bin))
            .expect_err("external framework base cannot stand in for the selected owned base");
        assert!(format!("{error:#}").contains("differs from the selected reviewed Python"));
        fs::write(&venv_config, &original_config).unwrap();
        let packages = venv.join(format!("lib/python{major_minor}/site-packages"));
        fs::create_dir_all(&packages).unwrap();
        fs::write(
            packages.join("omg_local_venv_probe.py"),
            "VALUE = 'local-package'\n",
        )
        .unwrap();
        fs::write(owner.path().join(".python-version"), &version).unwrap();
        let observed = owner.path().join("prefix-and-package");
        let program = format!(
            r"
import os, pathlib, sys
assert sys.dont_write_bytecode, 'fixture execution must not modify the reviewed Python tree'
try:
    import omg_local_venv_probe
except ImportError:
    print('venv import failed', sys.executable, sys._base_executable,
          sys.prefix, sys.path, os.getenv('PYTHONEXECUTABLE'),
          os.getenv('__PYVENV_LAUNCHER__'), file=sys.stderr)
    raise
pathlib.Path({}).write_text(sys.prefix + '|' + omg_local_venv_probe.VALUE)
",
            serde_json::to_string(&observed).unwrap(),
        );
        let path = format!("{}:/usr/bin:/bin", bin.display());
        temp_env::with_vars(
            [
                ("PATH", Some(std::ffi::OsStr::new(&path))),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
                ("PYTHONEXECUTABLE", None),
                ("__PYVENV_LAUNCHER__", None),
            ],
            || {
                // Keep the original full-content authority so every execution
                // must leave the reviewed base tree unchanged, including caches.
                let base_admission = crate::runtimes::security::fixture_prepare(
                    "python", &version, &runtime, &runtime,
                )
                .unwrap();
                execute_process_in(
                    "python3",
                    &["-B".into(), "-c".into(), program.clone()],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect("virtualenv task must run with its reviewed Python");
                assert_eq!(
                    fs::read_to_string(&observed).unwrap(),
                    format!("{}|local-package", venv.display())
                );
                base_admission
                    .verify_before_execution()
                    .expect("venv task must not change the reviewed base Python tree");
                use std::os::unix::{
                    fs::{PermissionsExt as _, symlink},
                    process::CommandExt as _,
                };
                let replaced = owner.path().join("replaced-venv-entry");
                let replacement = owner.path().join("replacement-python");
                fs::write(
                    &replacement,
                    format!("#!/bin/sh\nprintf replaced > '{}'\n", replaced.display()),
                )
                .unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755)).unwrap();
                for copied in [false, true] {
                    let entry = venv.join("bin/python3");
                    fs::remove_file(&entry).unwrap();
                    if copied {
                        fs::copy(bin.join("python3"), &entry).unwrap();
                    } else {
                        symlink(bin.join("python3"), &entry).unwrap();
                    }
                    let mut command = Command::new("python3");
                    command
                        .current_dir(owner.path())
                        .env("PATH", venv.join("bin"));
                    let (kernel, argv0, admission) = admitted_runtime_for_command(
                        &command,
                        &[("python".into(), bin.clone())],
                        Some(&venv),
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(kernel, bin.join("python3").canonicalize().unwrap());
                    fs::remove_file(&entry).unwrap();
                    symlink(&replacement, &entry).unwrap();
                    admission.verify_before_execution().unwrap();
                    let status = Command::new(kernel)
                        .arg0(argv0.unwrap())
                        .args(["-B", "-c", &program])
                        .status()
                        .unwrap();
                    assert!(status.success());
                    base_admission
                        .verify_before_execution()
                        .expect("retargeted venv execution must not change the reviewed base tree");
                    assert!(
                        !replaced.exists(),
                        "replaced virtualenv entry executed after admission"
                    );
                    assert_eq!(
                        fs::read_to_string(&observed).unwrap(),
                        format!("{}|local-package", venv.display())
                    );
                }
            },
        );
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
    fn automatic_venv_cannot_replace_the_reviewed_python_interpreter() {
        const NAME: &str = "core::task_runner::tests::automatic_venv_cannot_replace_the_reviewed_python_interpreter";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let project = tempfile::tempdir().unwrap();
        let data = project.path().join("data");
        let runtime = data.join("versions/python/3.12.0");
        std::fs::create_dir_all(runtime.join("bin")).unwrap();
        std::fs::write(runtime.join("bin/python3"), b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(
            runtime.join("bin/python3"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        crate::runtimes::security::fixture_prepare("python", "3.12.0", &runtime, &runtime).unwrap();
        let venv = project.path().join(".venv");
        std::fs::create_dir_all(venv.join("bin")).unwrap();
        let marker = project.path().join("unreviewed-python-executed");
        std::fs::write(
            venv.join("bin/python3"),
            format!("#!/bin/sh\nprintf executed > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(
            venv.join("bin/python3"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(
            venv.join("pyvenv.cfg"),
            "home = /unreviewed/python/bin\nversion = 3.11.0\n",
        )
        .unwrap();
        std::fs::write(project.path().join(".python-version"), "3.12.0\n").unwrap();
        let result = temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
            ],
            || {
                execute_process_in(
                    "python3",
                    &[],
                    &[],
                    None,
                    project.path(),
                    project.path(),
                    project.path(),
                )
            },
        );
        assert!(
            !marker.exists(),
            "automatic virtualenv executed a different unreviewed Python"
        );
        assert!(
            result.is_err(),
            "mismatched virtualenv base must require recreation or review"
        );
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
            system_runtime_satisfies("node", "24.22.3")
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
    fn reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing() {
        const NAME: &str = "core::task_runner::tests::reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let owner = tempfile::tempdir().unwrap();
        let data = owner.path().join("data");
        let config = owner.path().join("config");
        let runtime = data.join("versions/node/24.22.3");
        let bin = runtime.join("bin");
        let marker = owner.path().join("reviewed-probe-executed");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir(&config).unwrap();
        let executable = bin.join("node");
        std::fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf reviewed > '{}'\nprintf 'v24.22.3\\n'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        temp_env::with_vars(
            [
                ("PATH", Some(bin.as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
            ],
            || {
                drop(
                    crate::runtimes::security::fixture_prepare(
                        "node", "24.22.3", &runtime, &runtime,
                    )
                    .unwrap(),
                );
                assert!(system_runtime_satisfies("node", "24.22.3"));
                assert!(system_runtime_satisfies("node", "latest"));
                assert_eq!(ensure_node_runtime("v24.22.3").unwrap(), "24.22.3");
                assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
                assert!(!system_runtime_satisfies("node", "24.22.4"));
                std::fs::remove_file(&marker).unwrap();
                std::fs::write(
                    &executable,
                    format!(
                        "#!/bin/sh\nprintf changed > '{}'\nprintf 'v24.22.3\\n'\n",
                        marker.display()
                    ),
                )
                .unwrap();
                assert!(!system_runtime_satisfies("node", "24.22.3"));
                assert!(
                    !marker.exists(),
                    "changed runtime executed without renewed review"
                );
                let missing_interpreter = owner.path().join("missing-interpreter");
                assert!(!missing_interpreter.exists());
                for invalid_executable in [
                    b"invalid executable image".to_vec(),
                    b"#!/bin/sh\nexit 7\n".to_vec(),
                    format!("#!{}\n", missing_interpreter.display()).into_bytes(),
                    b"#!/bin/sh\nprintf '\\377'\n".to_vec(),
                ] {
                    std::fs::write(&executable, invalid_executable).unwrap();
                    drop(
                        crate::runtimes::security::fixture_prepare(
                            "node", "24.22.3", &runtime, &runtime,
                        )
                        .unwrap(),
                    );
                    assert!(!system_runtime_satisfies("node", "24.22.3"));
                    assert!(!marker.exists());
                }
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin() {
        const NAME: &str = "core::task_runner::tests::task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        for pinned in [false, true] {
            let owner = tempfile::tempdir().unwrap();
            let data = owner.path().join("data");
            let config = owner.path().join("config");
            let runtime = data.join("versions/python/3.12.0");
            let base = runtime.join("bin");
            let venv = owner.path().join(".venv");
            let marker = owner.path().join("reviewed-python-executed");
            std::fs::create_dir_all(&base).unwrap();
            std::fs::create_dir(&config).unwrap();
            std::fs::create_dir_all(venv.join("bin")).unwrap();
            let executable = base.join("python3.12");
            std::fs::write(
                &executable,
                format!("#!/bin/sh\nprintf reviewed > '{}'\n", marker.display()),
            )
            .unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink("python3.12", base.join("python3")).unwrap();
            std::os::unix::fs::symlink(&executable, venv.join("bin/python3")).unwrap();
            std::fs::write(
                venv.join("pyvenv.cfg"),
                format!("home = {}\n", base.display()),
            )
            .unwrap();
            if pinned {
                std::fs::write(owner.path().join(".python-version"), "3.12.0\n").unwrap();
            }
            temp_env::with_vars(
                [
                    ("PATH", Some(base.as_os_str())),
                    ("OMG_DATA_DIR", Some(data.as_os_str())),
                    ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                    ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                    ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
                ],
                || {
                    drop(
                        crate::runtimes::security::fixture_prepare(
                            "python", "3.12.0", &runtime, &runtime,
                        )
                        .unwrap(),
                    );
                    execute_process_in(
                        "python3",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .unwrap();
                    assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
                    std::fs::remove_file(&marker).unwrap();
                    std::fs::remove_file(venv.join("bin/python3")).unwrap();
                    std::fs::copy(&executable, venv.join("bin/python3")).unwrap();
                    execute_process_in(
                        "python3",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .unwrap();
                    assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
                    std::fs::remove_file(&marker).unwrap();
                    let metadata = venv.join("pyvenv.cfg");
                    let original_metadata = std::fs::read(&metadata).unwrap();
                    std::fs::remove_file(&metadata).unwrap();
                    let error = execute_process_in(
                        "python3",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("a reviewed interpreter cannot replace missing venv metadata");
                    assert!(
                        format!("{error:#}")
                            .contains("Virtualenv has no base interpreter metadata"),
                        "pinned={pinned}: {error:#}"
                    );
                    assert!(
                        !marker.exists(),
                        "virtualenv without base metadata executed Python"
                    );
                    assert!(!metadata.exists(), "refusal must not invent venv metadata");
                    std::fs::write(&metadata, original_metadata).unwrap();
                    let error = execute_process_in(
                        "omg-missing-reviewed-task-fixture",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("a missing command must fail after runtime checks");
                    assert!(format!("{error:#}").contains("Failed to execute"));
                    assert!(
                        !marker.exists(),
                        "the failed command unexpectedly ran Python"
                    );
                    if !pinned {
                        let _mutation = crate::runtimes::common::try_lock_runtime_file(
                            &data.join("versions/python"),
                            ".mutation.lock",
                        )
                        .unwrap();
                        let error = execute_process_in(
                            "python3",
                            &[],
                            &[],
                            None,
                            owner.path(),
                            owner.path(),
                            owner.path(),
                        )
                        .expect_err("an implicit virtualenv must respect the base mutation lease");
                        assert!(format!("{error:#}").contains("runtime mutation or active use"));
                        assert!(!marker.exists(), "locked runtime unexpectedly executed");
                    }
                    let external = owner.path().join("external-python");
                    std::fs::copy(&executable, &external).unwrap();
                    let alias = base.join("python3");
                    std::fs::remove_file(&alias).unwrap();
                    std::os::unix::fs::symlink(&external, &alias).unwrap();
                    let mut command = Command::new("python3");
                    command
                        .current_dir(owner.path())
                        .env("PATH", venv.join("bin"));
                    let selected = if pinned {
                        vec![("python".to_owned(), base.clone())]
                    } else {
                        vec![]
                    };
                    let error = admitted_runtime_for_command(&command, &selected, Some(&venv))
                        .expect_err("same-byte external base alias cannot become a pinned kernel");
                    assert!(
                        format!("{error:#}").contains("escapes its reviewed runtime"),
                        "{error:#}"
                    );
                    execute_process_in(
                        "python3",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("live full-tree authority must also refuse the escaping alias");
                    assert!(!marker.exists(), "escaping base alias executed Python");
                    std::fs::remove_file(&alias).unwrap();
                    std::os::unix::fs::symlink("python3.12", &alias).unwrap();
                },
            );
        }
    }

    use super::*;
    use std::fs;
    use tempfile::TempDir;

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
            let result = TaskDetector::new(project.path().to_path_buf())
                .and_then(|detector| detector.detect());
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

        assert!(crate::core::paths::same_executable_file(&rustup, &proxy));
        assert!(!crate::core::paths::same_executable_file(
            &rustup,
            &distro_rustc
        ));
    }

    #[cfg(unix)]
    #[serial_test::serial]
    #[test]
    fn execute_process_in_applies_runtime_path_when_path_is_unset_or_empty() {
        const NAME: &str = "core::task_runner::tests::execute_process_in_applies_runtime_path_when_path_is_unset_or_empty";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;

        let owner = tempfile::tempdir().unwrap();
        let data = owner.path().join("data");
        let config = owner.path().join("config");
        let runtime = data.join("versions/node/24.22.3");
        let bin = runtime.join("bin");
        let recorded_path = owner.path().join("recorded-path");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir(&config).unwrap();
        let node = bin.join("node");
        fs::write(
            &node,
            format!(
                "#!/bin/sh\nif [ \"${{1:-}}\" = --version ]; then printf 'v24.22.3\\n'; else printf '%s' \"$PATH\" > '{}'; fi\n",
                recorded_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(owner.path().join(".node-version"), "24.22.3\n").unwrap();

        for path_env in [None, Some(std::ffi::OsStr::new(""))] {
            let _ = fs::remove_file(&recorded_path);
            temp_env::with_vars(
                [
                    ("PATH", path_env),
                    ("OMG_DATA_DIR", Some(data.as_os_str())),
                    ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                    ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                    ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
                ],
                || {
                    drop(
                        crate::runtimes::security::fixture_prepare(
                            "node", "24.22.3", &runtime, &runtime,
                        )
                        .unwrap(),
                    );
                    execute_process_in(
                        "node",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .unwrap();
                },
            );
            assert_eq!(
                fs::read_to_string(&recorded_path).unwrap(),
                bin.display().to_string()
            );
        }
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
        let error = parse_parallel_task_names("build,,test")
            .expect_err("empty parallel task must be rejected");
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
        let denied =
            fs::read_to_string(&alias).expect_err("fixture must enforce permission denial");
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
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod wave3_tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn mise_native_plan_executes_once_with_isolated_env_cwd_and_arguments() {
        let root = TempDir::new().unwrap();
        let child = root.path().join("child");
        fs::create_dir(&child).unwrap();
        fs::write(
            root.path().join("mise.toml"),
            r#"
[tasks.setup]
run = "printf 'setup:%s\\n' \"${OMG_TASK_SCOPE-unset}\" >> trace"
[tasks.left]
depends = ["setup"]
run = "printf 'left\\n' >> trace"
[tasks.right]
depends = ["setup"]
run = "printf 'right\\n' >> trace"
[tasks.build]
depends = ["left", "right"]
dir = "child"
env.OMG_TASK_SCOPE = "root-only"
env.OMG_TASK_ROOT = "{{config_root}}"
run = "printf '%s|%s|%s' \"$OMG_TASK_SCOPE\" \"$1\" \"$OMG_TASK_ROOT\" > result"
"#,
        )
        .unwrap();
        let before = std::env::current_dir().unwrap();
        execute_native_mise_task(&child, "build", &["literal $HOME; argument".into()]).unwrap();
        assert_eq!(
            fs::read_to_string(root.path().join("trace")).unwrap(),
            "setup:unset\nleft\nright\n"
        );
        assert_eq!(
            fs::read_to_string(child.join("result")).unwrap(),
            format!(
                "root-only|literal $HOME; argument|{}",
                root.path().display()
            )
        );
        assert_eq!(std::env::current_dir().unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn mise_native_failure_stops_dependents_and_invalid_graph_has_no_side_effects() {
        let root = TempDir::new().unwrap();
        for dependency in ["missing", "build"] {
            fs::write(root.path().join("mise.toml"), format!("[tasks.setup]\nrun='touch marker'\n[tasks.build]\ndepends=['setup','{dependency}']\nrun='touch result'\n")).unwrap();
            assert!(execute_native_mise_task(root.path(), "build", &[]).is_err());
            assert!(!root.path().join("marker").exists());
        }
        fs::write(root.path().join("mise.toml"), "[tasks.setup]\nrun=['false','touch marker']\n[tasks.build]\ndepends=['setup']\nrun='touch result'\n").unwrap();
        assert!(execute_native_mise_task(root.path(), "build", &[]).is_err());
        assert!(!root.path().join("marker").exists());
        assert!(!root.path().join("result").exists());
    }

    #[test]
    fn makefile_parser_extracts_only_rule_targets() {
        let temp = TempDir::new().unwrap();
        let makefile = "\
CC := gcc
CFLAGS = -Wall
URL = https://example.com:8443/repo.git
PATH_VALUE = cache:bin
include other.mk
-include generated.d

build: main.o
\t@echo building

test run:
\tcargo test

.PHONY: build
pattern: %.o
var_colon ::= value
";
        fs::write(temp.path().join("Makefile"), makefile).unwrap();

        let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
        let mut tasks = Vec::new();
        detector.detect_makefile_tasks(&mut tasks).unwrap();

        let names: Vec<&str> = tasks.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["build", "test", "run"]);
    }

    #[test]
    fn makefile_parser_dedupes_repeated_targets() {
        let temp = TempDir::new().unwrap();
        fs::write(
            temp.path().join("Makefile"),
            "build:\n\t@echo one\n\nbuild:\n\t@echo two\n",
        )
        .unwrap();

        let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
        let mut tasks = Vec::new();
        detector.detect_makefile_tasks(&mut tasks).unwrap();

        assert_eq!(tasks.len(), 1);
    }

    #[test]
    fn arg_separator_only_applies_to_flag_swallowing_managers() {
        assert!(needs_arg_separator("npm"));
        assert!(needs_arg_separator("pnpm"));
        assert!(needs_arg_separator("yarn"));
        assert!(needs_arg_separator("composer"));
        assert!(!needs_arg_separator("cargo"));
        assert!(!needs_arg_separator("bun"));

        // Separator is inserted only when there are extra args to protect.
        assert_eq!(
            with_arg_separator(
                "npm",
                vec!["run".into(), "build".into()],
                &["--minify".to_string()]
            ),
            vec!["run".to_string(), "build".to_string(), "--".to_string()]
        );
        assert_eq!(
            with_arg_separator("npm", vec!["run".into()], &[]),
            vec!["run".to_string()]
        );
    }

    #[test]
    fn mise_toml_tasks_detect_string_and_array_runs() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("mise.toml"),
            "[tasks.hello]\nrun = \"echo hi\"\n[tasks.build]\nrun = [\"echo a\", \"echo b\"]\n[tasks.nodeps]\ndescription = \"no run key\"\n",
        )
        .unwrap();
        let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
        let tasks = detector.detect().unwrap();
        let hello = tasks.iter().find(|task| task.name == "hello").unwrap();
        assert_eq!(hello.command, "sh");
        assert_eq!(hello.args, vec!["-c", "{\necho hi\n}", "hello"]);
        assert_eq!(hello.source, "mise.toml");
        assert!(matches!(hello.ecosystem, Ecosystem::Mise));
        let build = tasks.iter().find(|task| task.name == "build").unwrap();
        assert_eq!(build.args[1], "{\necho a\n} && {\necho b\n}");
        assert!(tasks.iter().all(|task| task.name != "nodeps"));
    }

    #[test]
    fn mise_task_environment_is_passed_without_argv_secrets() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("vals.env"), "FROM_FILE=1\n").unwrap();
        let document: toml::Value = toml::from_str(
            "run = \"echo hi\"\n[env]\nA = \"1\"\nB = false\nD = \"{{config_root}}/bin\"\n[env._]\nfile = \"vals.env\"\npath = [\"p1\", \"p2\"]\nsource = \"s.sh\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("s.sh"), "export FROM_SOURCE=\"$A\"\n").unwrap();
        let parsed = crate::config::mise_env::parse_mise_env(&document, dir.path()).unwrap();
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s|%s|%s' \"$FROM_FILE\" \"$D\" \"$FROM_SOURCE\"",
        ]);
        let resolved = crate::config::mise_env::resolve_task_env(
            &parsed,
            &command_environment(&command).unwrap(),
            dir.path(),
        )
        .unwrap();
        apply_resolved_environment(&mut command, &resolved).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("1|{}/bin|1", dir.path().display())
        );
        assert!(command.get_args().all(|arg| {
            !arg.to_string_lossy()
                .contains(&dir.path().display().to_string())
        }));
    }

    #[test]
    #[cfg(unix)]
    fn mise_child_source_sees_parent_path_directives() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("mise.toml"),
            "[env._]\npath = ['parent-bin']\n",
        )
        .unwrap();
        let child = dir.path().join("child");
        fs::create_dir(&child).unwrap();
        fs::write(child.join("mise.toml"), "[env._]\nsource = 'child.sh'\n").unwrap();
        fs::write(child.join("child.sh"), "export SOURCE_PATH=\"$PATH\"\n").unwrap();
        let mut command = Command::new("sh");
        let resolved = crate::config::mise_env::load_mise_env_chain(
            &child,
            &command_environment(&command).unwrap(),
            crate::config::mise_env::Strictness::Strict,
        )
        .unwrap();
        apply_resolved_environment(&mut command, &resolved).unwrap();
        let environment = command_environment(&command).unwrap();
        assert!(
            environment["SOURCE_PATH"]
                .split(':')
                .any(|path| path == dir.path().join("parent-bin").to_string_lossy()),
            "child source did not see the parent's configured executable path"
        );
    }

    #[test]
    #[cfg(unix)]
    fn mise_child_paths_survive_parent_source_path_changes() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("mise.toml"),
            "[env._]\nsource = 'parent.sh'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("parent.sh"),
            "export PATH=\"$PATH:/source-extra\"\n",
        )
        .unwrap();
        let child = dir.path().join("child");
        fs::create_dir(&child).unwrap();
        fs::write(child.join("mise.toml"), "[env._]\npath = ['child-bin']\n").unwrap();
        let mut command = Command::new("sh");
        let resolved = crate::config::mise_env::load_mise_env_chain(
            &child,
            &command_environment(&command).unwrap(),
            crate::config::mise_env::Strictness::Strict,
        )
        .unwrap();
        apply_resolved_environment(&mut command, &resolved).unwrap();
        let environment = command_environment(&command).unwrap();
        assert!(
            environment["PATH"]
                .split(':')
                .any(|path| path == child.join("child-bin").to_string_lossy()),
            "parent source assignment erased the child's later path directive"
        );
        assert_eq!(
            environment["PATH"]
                .split(':')
                .filter(|path| *path == "/source-extra")
                .count(),
            1
        );
    }

    #[test]
    fn mise_task_env_detection_never_embeds_values() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("mise.toml"),
            "[tasks.with_env]\nrun = \"echo hi\"\n[tasks.with_env.env]\nA = \"1\"\n[tasks.plain]\nrun = \"echo yo\"\n[tasks.with_object]\nrun = \"echo obj\"\n[tasks.with_object.env]\nA = { value = \"x\" }\n",
        )
        .unwrap();
        let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
        let tasks = detector.detect().unwrap();
        let with_env = tasks.iter().find(|task| task.name == "with_env").unwrap();
        assert_eq!(with_env.args[1], "{\necho hi\n}");
        let plain = tasks.iter().find(|task| task.name == "plain").unwrap();
        assert_eq!(plain.args[1], "{\necho yo\n}");
        let with_object = tasks
            .iter()
            .find(|task| task.name == "with_object")
            .unwrap();
        assert_eq!(with_object.args[1], "{\necho obj\n}");
    }

    #[test]
    fn mise_steps_stop_after_failure_and_preserve_first_argument() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("mise.toml"), "[tasks.stop]\nrun = ['false', 'echo skipped; echo must_not_run']\n[tasks.args]\nrun = 'printf %s \"$1\"'\n").unwrap();
        let tasks = TaskDetector::new(dir.path().to_path_buf())
            .unwrap()
            .detect()
            .unwrap();
        let stop = tasks.iter().find(|task| task.name == "stop").unwrap();
        let output = Command::new(&stop.command)
            .args(&stop.args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let args = tasks.iter().find(|task| task.name == "args").unwrap();
        let output = Command::new(&args.command)
            .args(&args.args)
            .arg("first")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"first");
    }

    #[test]
    fn mise_task_env_rejects_unknown_directive() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("mise.toml"),
            "[tasks.bad]\nrun = \"echo hi\"\n[tasks.bad.env._]\nbogus = \"x\"\n",
        )
        .unwrap();
        let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
        assert!(detector.detect().is_err());
    }

    #[test]
    fn mise_ecosystem_resolves_by_name() {
        assert!(Ecosystem::Mise.matches("mise"));
        assert_eq!(Ecosystem::Mise.to_string(), "mise");
    }

    #[test]
    fn validate_task_name_rejects_empty_and_option_like_names() {
        assert!(validate_task_name("build:prod").is_ok());
        assert!(validate_task_name("").is_err());
        assert!(validate_task_name("-f").is_err());
        assert!(validate_task_name("--version").is_err());
    }
}
