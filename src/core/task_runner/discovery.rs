//! Read bounded project manifests and resolve tasks across ecosystems.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use dialoguer::{Select, theme::ColorfulTheme};
use serde::Deserialize;

use super::{Ecosystem, OmgProjectConfig, Task, TaskDetector};
use crate::cli::style;

pub(super) fn read_optional_file(path: &Path) -> Result<Option<String>> {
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

    pub(super) fn detect_makefile_tasks(&self, tasks: &mut Vec<Task>) -> Result<()> {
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

        // Explicit choices must never fall through to a different runner
        // or to an executable on PATH when detection found no such task.
        if let Some(ecosystem_name) = using {
            matches.retain(|t| t.ecosystem.matches(ecosystem_name));

            if matches.is_empty() {
                anyhow::bail!("No task '{task_name}' found for ecosystem '{ecosystem_name}'");
            }
        }

        if all {
            anyhow::ensure!(
                !matches.is_empty(),
                "No detected task '{task_name}' to run with --all"
            );
            return Ok(matches);
        }

        if using.is_none()
            && let Some(preferred_ecosystem) = self.config.scripts.get(task_name)
            && matches
                .iter()
                .any(|task| task.ecosystem.matches(preferred_ecosystem))
        {
            matches.retain(|task| task.ecosystem.matches(preferred_ecosystem));
        }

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

pub(super) fn detect_js_package_manager(current_dir: &std::path::Path) -> Result<Option<String>> {
    let path = current_dir.join("package.json");
    let Some(content) = read_optional_file(&path)? else {
        return Ok(None);
    };
    let pkg: PackageJson = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;

    if let Some(package_manager) = pkg.package_manager {
        return parse_package_manager_name(&package_manager).map(Some);
    }

    if current_dir.join("bun.lock").exists() || current_dir.join("bun.lockb").exists() {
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

pub(super) fn detect_js_runtime(current_dir: &std::path::Path) -> Result<Option<(String, String)>> {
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

pub(super) fn parse_package_manager_name(value: &str) -> Result<String> {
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

pub(super) fn load_native_mise_tasks(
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

#[cfg(test)]
mod tests;
