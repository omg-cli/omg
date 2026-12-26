//! Task detection, manifest parsing, and ecosystem resolution.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use dialoguer::{Select, theme::ColorfulTheme};
use serde::Deserialize;

use crate::cli::style;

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
    pub(super) const fn priority(&self) -> i32 {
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

    pub(super) fn matches(&self, name: &str) -> bool {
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
    scripts: Option<HashMap<String, serde_json::Value>>,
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

#[derive(Deserialize)]
struct Pipfile {
    scripts: Option<HashMap<String, String>>,
}

fn read_bounded_reader(reader: impl std::io::Read, path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read;
    let mut content = String::new();
    reader
        .take(max_bytes + 1)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= max_bytes,
        "Task file {} exceeds {} bytes; refusing to load",
        path.display(),
        max_bytes
    );
    Ok(content)
}

pub(super) fn read_optional_file(path: &Path) -> Result<Option<String>> {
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
    read_bounded_reader(file, path, MAX_TASK_FILE_BYTES).map(Some)
}

fn read_package_json(current_dir: &Path) -> Result<Option<PackageJson>> {
    let path = current_dir.join("package.json");
    let Some(content) = read_optional_file(&path)? else {
        return Ok(None);
    };
    let pkg: PackageJson = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    Ok(Some(pkg))
}

fn package_manager_from_manifest(current_dir: &Path, pkg: &PackageJson) -> Result<String> {
    if let Some(package_manager) = &pkg.package_manager {
        return parse_package_manager_name(package_manager);
    }

    if current_dir.join("bun.lockb").exists() || current_dir.join("bun.lock").exists() {
        return Ok("bun".to_string());
    }
    if current_dir.join("pnpm-lock.yaml").exists() {
        return Ok("pnpm".to_string());
    }
    if current_dir.join("yarn.lock").exists() {
        return Ok("yarn".to_string());
    }
    Ok("npm".to_string())
}

pub(super) fn detect_js_package_manager(current_dir: &Path) -> Result<Option<String>> {
    let Some(pkg) = read_package_json(current_dir)? else {
        return Ok(None);
    };
    package_manager_from_manifest(current_dir, &pkg).map(Some)
}

pub(super) fn detect_js_runtime(current_dir: &Path) -> Result<Option<(String, String)>> {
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
) -> Result<BTreeMap<String, crate::config::mise_tasks::NativeTask>> {
    let selection = std::env::var("MISE_ENV")
        .ok()
        .map(|value| ("MISE_ENV".to_owned(), value))
        .into_iter()
        .collect();
    let documents = crate::config::mise_config::load(directory, &selection)?;
    crate::config::mise_tasks::parse(&documents)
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
        let Some(pkg) = read_package_json(&self.current_dir)? else {
            return Ok(());
        };
        let package_manager = package_manager_from_manifest(&self.current_dir, &pkg)?;
        let js_ecosystem = if package_manager == "bun" {
            Ecosystem::Bun
        } else {
            Ecosystem::Node
        };

        let mut has_install_script = false;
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
        for (name, script) in scripts {
            anyhow::ensure!(
                script.is_string()
                    || script
                        .as_array()
                        .is_some_and(|steps| steps.iter().all(serde_json::Value::is_string)),
                "Invalid script '{name}' in {}: expected a string or list of strings",
                path.display()
            );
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

        let pipfile_path = self.current_dir.join("Pipfile");
        if let Some(content) = read_optional_file(&pipfile_path)? {
            let pipfile: Pipfile = toml::from_str(&content)
                .with_context(|| format!("Failed to parse {}", pipfile_path.display()))?;
            if let Some(scripts) = pipfile.scripts {
                for (name, _) in scripts {
                    tasks.push(Task {
                        name: name.clone(),
                        command: "pipenv".to_string(),
                        args: vec!["run".to_string(), name],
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
        if let Some(source) = ["build.gradle", "build.gradle.kts"]
            .into_iter()
            .find(|file| self.current_dir.join(file).exists())
        {
            for t in ["build", "test", "run", "clean"] {
                tasks.push(Task {
                    name: t.to_string(),
                    command: "./gradlew".to_string(),
                    args: vec![t.to_string()],
                    source: source.to_string(),
                    ecosystem: Ecosystem::Java,
                });
            }
        }
    }

    pub fn detect(&self) -> Result<Vec<Task>> {
        self.detect_for(None)
    }

    fn detect_for(&self, using: Option<&str>) -> Result<Vec<Task>> {
        let mut tasks = Vec::new();
        let selected = |ecosystem: Ecosystem| using.is_none_or(|name| ecosystem.matches(name));

        if selected(Ecosystem::Node) || selected(Ecosystem::Bun) {
            self.detect_js_tasks(&mut tasks)?;
        }
        if selected(Ecosystem::Deno) {
            self.detect_deno_tasks(&mut tasks)?;
        }
        if selected(Ecosystem::Php) {
            self.detect_php_tasks(&mut tasks)?;
        }
        if selected(Ecosystem::Rust) {
            self.detect_rust_tasks(&mut tasks);
        }
        if selected(Ecosystem::Make) {
            self.detect_makefile_tasks(&mut tasks)?;
        }
        if selected(Ecosystem::Python) {
            self.detect_python_tasks(&mut tasks)?;
        }
        if selected(Ecosystem::Java) {
            self.detect_java_tasks(&mut tasks);
        }
        if selected(Ecosystem::Mise) {
            self.detect_mise_tasks(&mut tasks)?;
        }

        if selected(Ecosystem::Go)
            && let Some(source) = ["Taskfile.yml", "Taskfile.yaml"]
                .into_iter()
                .find(|file| self.current_dir.join(file).exists())
        {
            tasks.push(Task {
                name: "list".to_string(),
                command: "task".to_string(),
                args: vec!["--list".to_string()],
                source: source.to_string(),
                ecosystem: Ecosystem::Go,
            });
        }

        if selected(Ecosystem::Ruby) && self.current_dir.join("Rakefile").exists() {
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
        self.resolve_with_selector(task_name, using, all, |items| {
            Self::select_task_with(
                task_name,
                items,
                console::user_attended(),
                &console::Term::stderr(),
            )
        })
    }

    fn select_task_with(
        task_name: &str,
        items: &[String],
        attended: bool,
        term: &console::Term,
    ) -> Result<usize> {
        if !attended {
            anyhow::bail!(
                "Task '{task_name}' exists in multiple ecosystems; rerun with --using <ecosystem>"
            );
        }
        Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Which one did you mean?")
            .items(items)
            .default(0)
            .interact_on(term)
            .map_err(anyhow::Error::from)
    }

    fn resolve_with_selector(
        &self,
        task_name: &str,
        using: Option<&str>,
        all: bool,
        select: impl FnOnce(&[String]) -> Result<usize>,
    ) -> Result<Vec<Task>> {
        let all_tasks = self.detect_for(using)?;
        let mut matches: Vec<Task> = all_tasks
            .into_iter()
            .filter(|t| t.name == task_name)
            .collect();

        if let Some(ecosystem_name) = using {
            matches.retain(|t| t.ecosystem.matches(ecosystem_name));

            if matches.is_empty() {
                anyhow::bail!("No task '{task_name}' found for ecosystem '{ecosystem_name}'");
            }
        }

        if all || matches.len() <= 1 {
            return Ok(matches);
        }

        if let Some(preferred_ecosystem) = self.config.scripts.get(task_name)
            && matches
                .iter()
                .any(|task| task.ecosystem.matches(preferred_ecosystem))
        {
            matches.retain(|task| task.ecosystem.matches(preferred_ecosystem));
        }

        if matches.len() > 1 {
            matches.sort_by_key(|m| std::cmp::Reverse(m.ecosystem.priority()));
            if matches[0].ecosystem.priority() > matches[1].ecosystem.priority() {
                return Ok(vec![matches.swap_remove(0)]);
            }

            let items: Vec<String> = matches
                .iter()
                .map(|t| format!("{} (via {})", t.ecosystem, t.source))
                .collect();

            println!(
                "{} Found '{}' in multiple ecosystems:",
                style::runtime("OMG"),
                task_name
            );
            let selection = select(&items)?;

            return Ok(vec![matches.swap_remove(selection)]);
        }

        Ok(matches)
    }
}

pub fn detect_tasks() -> Result<Vec<Task>> {
    let detector = TaskDetector::new(std::env::current_dir()?)?;
    detector.detect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn ecosystem_display_priority_and_aliases_cover_all_variants() {
        assert_eq!(Ecosystem::Bun.to_string(), "Bun");
        assert_eq!(Ecosystem::Ruby.to_string(), "Ruby");
        assert_eq!(Ecosystem::Go.priority(), 75);
        assert_eq!(Ecosystem::Ruby.priority(), 70);
        assert_eq!(Ecosystem::Java.priority(), 60);
        assert_eq!(Ecosystem::Php.priority(), 50);
        assert_eq!(Ecosystem::Mise.priority(), 45);
        assert!(Ecosystem::Ruby.matches("rb"));
        assert!(Ecosystem::Ruby.matches("rake"));
    }

    #[test]
    fn read_optional_file_rejects_oversized_file() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("huge.json");
        fs::write(&path, vec![b'a'; 1024 * 1024 + 1]).expect("write oversized file");
        let err = read_optional_file(&path).expect_err("oversized file must be rejected");
        assert!(err.to_string().contains("exceeds"));
    }

    #[test]
    fn js_detection_covers_yarn_bun_and_existing_install_script() {
        let yarn_dir = TempDir::new().expect("yarn tempdir");
        fs::write(
            yarn_dir.path().join("package.json"),
            r#"{"scripts":{"install":"echo custom"}}"#,
        )
        .expect("write yarn package.json");
        fs::write(yarn_dir.path().join("yarn.lock"), "").expect("write yarn.lock");
        assert_eq!(
            detect_js_package_manager(yarn_dir.path()).expect("detect yarn"),
            Some("yarn".to_string())
        );
        let yarn_tasks = TaskDetector::new(yarn_dir.path().to_path_buf())
            .expect("yarn detector")
            .detect()
            .expect("detect yarn tasks");
        assert_eq!(yarn_tasks.len(), 1);
        assert_eq!(yarn_tasks[0].name, "install");
        assert_eq!(yarn_tasks[0].args, vec!["run", "install"]);

        let bun_dir = TempDir::new().expect("bun tempdir");
        fs::write(bun_dir.path().join("package.json"), "{}").expect("write bun package.json");
        fs::write(bun_dir.path().join("bun.lock"), "").expect("write bun.lock");
        assert_eq!(
            detect_js_runtime(bun_dir.path()).expect("detect bun runtime"),
            Some(("bun".to_string(), "latest".to_string()))
        );
    }

    #[test]
    fn polyglot_detectors_cover_deno_php_python_java_and_ruby() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("deno.json"),
            r#"{"tasks":{"dev":"deno run main.ts"}}"#,
        )
        .expect("write deno.json");
        fs::write(dir.path().join("composer.json"), "{}").expect("write empty composer.json");
        fs::write(
            dir.path().join("pyproject.toml"),
            "[tool.poetry.scripts]\nstart = \"app:main\"\n",
        )
        .expect("write pyproject.toml");
        fs::write(dir.path().join("Pipfile"), "[packages]\n")
            .expect("write Pipfile without scripts");
        fs::write(dir.path().join("pom.xml"), "<project/>").expect("write pom.xml");
        fs::write(dir.path().join("Rakefile"), "task :default\n").expect("write Rakefile");

        let detector = TaskDetector::new(dir.path().to_path_buf()).expect("detector");
        let tasks = detector.detect().expect("detect tasks");
        assert!(
            tasks
                .iter()
                .any(|t| t.ecosystem == Ecosystem::Deno && t.name == "dev")
        );
        assert!(tasks.iter().any(|t| t.ecosystem == Ecosystem::Python
            && t.command == "poetry"
            && t.name == "start"));
        assert!(
            tasks.iter().any(|t| t.ecosystem == Ecosystem::Java
                && t.command == "mvn"
                && t.name == "compile")
        );
        assert!(
            tasks.iter().any(|t| t.ecosystem == Ecosystem::Ruby
                && t.command == "rake"
                && t.name == "tasks")
        );

        let empty_deno = TempDir::new().expect("empty deno tempdir");
        fs::write(empty_deno.path().join("deno.json"), "{}").expect("write empty deno.json");
        let empty_tasks = TaskDetector::new(empty_deno.path().to_path_buf())
            .expect("empty deno detector")
            .detect()
            .expect("detect empty deno");
        assert!(empty_tasks.is_empty());
    }

    #[test]
    fn resolve_reports_missing_ecosystem_task_and_equal_priority_ambiguity() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"dev":"node index.js"}}"#,
        )
        .expect("write package.json");
        fs::write(
            dir.path().join("deno.json"),
            r#"{"tasks":{"dev":"deno run index.ts"}}"#,
        )
        .expect("write deno.json");

        let detector = TaskDetector::new(dir.path().to_path_buf()).expect("detector");
        let missing = detector
            .resolve("missing", Some("rust"), false)
            .expect_err("missing task for ecosystem must fail");
        assert!(missing.to_string().contains("No task 'missing' found"));

        let ambiguous = detector
            .resolve("dev", None, false)
            .expect_err("equal-priority ambiguity must fail in non-TTY");
        assert!(ambiguous.to_string().contains("multiple ecosystems"));

        assert!(
            TaskDetector::select_task_with(
                "dev",
                &["npm".to_string(), "deno".to_string()],
                true,
                &console::Term::buffered_stderr(),
            )
            .is_err()
        );
        let chosen = detector
            .resolve_with_selector("dev", None, false, |_| Ok(1))
            .expect("injected selector picks second match");
        assert_eq!(chosen.len(), 1);

        // Cover manifests without scripts sections and bounded reader limit.
        let bare = TempDir::new().expect("bare tempdir");
        fs::write(bare.path().join("package.json"), r#"{"name":"noscripts"}"#).expect("pkg");
        fs::write(
            bare.path().join("pyproject.toml"),
            "[project]\nname = \"demo\"\n",
        )
        .expect("pyproject");
        let bare_tasks = TaskDetector::new(bare.path().to_path_buf())
            .expect("bare detector")
            .detect()
            .expect("bare detect");
        assert!(bare_tasks.iter().any(|t| t.name == "install"));

        let oversized = read_bounded_reader(&b"abcdef"[..], Path::new("fake.json"), 3)
            .expect_err("oversized stream must fail");
        assert!(oversized.to_string().contains("exceeds 3 bytes"));
    }

    #[test]
    fn detect_for_selects_bun_and_gates_taskfile_and_rakefile_by_ecosystem() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("package.json"),
            r#"{"packageManager":"bun@1.2.0","scripts":{"dev":"bun run index.ts"}}"#,
        )
        .expect("write package.json");
        fs::write(dir.path().join("Taskfile.yml"), "version: '3'\n").expect("write Taskfile.yml");
        fs::write(dir.path().join("Rakefile"), "task :default\n").expect("write Rakefile");

        let detector = TaskDetector::new(dir.path().to_path_buf()).expect("detector");

        let bun_resolved = detector
            .resolve("dev", Some("bun"), false)
            .expect("resolve bun task with --using bun");
        assert_eq!(bun_resolved.len(), 1);
        assert_eq!(bun_resolved[0].ecosystem, Ecosystem::Bun);
        assert_eq!(bun_resolved[0].command, "bun");

        let bun_tasks = detector.detect_for(Some("bun")).expect("detect bun");
        assert!(bun_tasks.iter().all(|t| t.ecosystem == Ecosystem::Bun));

        let go_tasks = detector.detect_for(Some("go")).expect("detect go");
        assert_eq!(go_tasks.len(), 1);
        assert_eq!(go_tasks[0].ecosystem, Ecosystem::Go);
        assert_eq!(go_tasks[0].name, "list");

        let ruby_tasks = detector.detect_for(Some("ruby")).expect("detect ruby");
        assert_eq!(ruby_tasks.len(), 1);
        assert_eq!(ruby_tasks[0].ecosystem, Ecosystem::Ruby);
        assert_eq!(ruby_tasks[0].name, "tasks");
    }
}
