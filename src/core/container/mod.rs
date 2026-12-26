//! Container runtime integration (Docker/Podman)
//!
//! Provides:
//! - Auto-detection of Docker or Podman
//! - Run commands in containers with OMG environment
//! - Build development containers with runtime versions
//! - Interactive shell access to containers

mod dockerfile;
mod review;

use std::path::{Component, Path};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use self::dockerfile::detect_container_shell;
use self::review::ReviewedGeneratedBuild;
#[cfg(test)]
use self::review::{GENERATED_RECIPE_MARKER, generated_recipe};

pub use self::dockerfile::{GeneratedDockerfile, InstallerDigests};
pub(crate) use self::dockerfile::{ensure_dockerignore, normalized_base_image};

/// Supported container runtimes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainerRuntime {
    Docker,
    Podman,
}

impl ContainerRuntime {
    /// Get the command name for this runtime
    #[must_use]
    pub fn command(&self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }

    /// Check if this runtime is available
    #[must_use]
    pub fn is_available(&self) -> bool {
        is_program_available(self.command(), crate::core::paths::test_mode())
    }
}

pub(super) fn resolve_runtime_program(
    command: &str,
    test_mode: bool,
) -> Result<std::path::PathBuf> {
    if test_mode {
        Ok(which::which(command)
            .with_context(|| format!("Container runtime '{command}' not found on PATH"))?
            .canonicalize()?)
    } else {
        crate::core::privilege::root_controlled_program_path(command)
    }
}

fn is_program_available(command: &str, test_mode: bool) -> bool {
    let Ok(program) = resolve_runtime_program(command, test_mode) else {
        return false;
    };
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl std::fmt::Display for ContainerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Docker => write!(f, "Docker"),
            Self::Podman => write!(f, "Podman"),
        }
    }
}

/// Detect available container runtime (prefers Podman for rootless)
#[must_use]
pub fn detect_runtime() -> Option<ContainerRuntime> {
    // Prefer Podman (rootless by default, better security)
    if ContainerRuntime::Podman.is_available() {
        return Some(ContainerRuntime::Podman);
    }
    if ContainerRuntime::Docker.is_available() {
        return Some(ContainerRuntime::Docker);
    }
    None
}

/// Container configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerConfig {
    /// Base image to use
    pub image: String,
    /// Container name (optional)
    pub name: Option<String>,
    /// Environment variables
    pub env: Vec<(String, String)>,
    /// Volume mounts (host:container)
    pub volumes: Vec<(String, String)>,
    /// Working directory inside container
    pub workdir: Option<String>,
    /// Whether to remove container after exit
    pub rm: bool,
    /// Whether to run interactively with TTY
    pub interactive: bool,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            image: "ubuntu:24.04".to_string(),
            name: None,
            env: Vec::new(),
            volumes: Vec::new(),
            workdir: None,
            rm: true,
            interactive: true,
        }
    }
}

/// Container manager for running commands in containers
pub struct ContainerManager {
    runtime: ContainerRuntime,
}

impl ContainerManager {
    /// Create a new container manager
    pub fn new() -> Result<Self> {
        let runtime =
            detect_runtime().context("No container runtime found. Install Docker or Podman.")?;
        Ok(Self { runtime })
    }

    /// Create with a specific runtime
    #[must_use]
    pub fn with_runtime(runtime: ContainerRuntime) -> Self {
        Self { runtime }
    }

    fn resolve_runtime_program(&self) -> Result<std::path::PathBuf> {
        resolve_runtime_program(self.runtime.command(), crate::core::paths::test_mode())
    }

    #[cfg(test)]
    fn resolve_runtime_program_with(&self, test_mode: bool) -> Result<std::path::PathBuf> {
        resolve_runtime_program(self.runtime.command(), test_mode)
    }

    /// Run a command in a container and wait for it to exit
    pub fn run(&self, config: &ContainerConfig, command: &[&str]) -> Result<i32> {
        self.run_with_detach(config, command, false)
    }

    /// Start a command in a background (detached) container.
    ///
    /// Unlike [`ContainerManager::run`], this passes `--detach` so the caller
    /// returns immediately; the runtime prints the container ID on stdout.
    /// See <https://docs.docker.com/reference/cli/docker/container/run/>.
    pub fn run_detached(&self, config: &ContainerConfig, command: &[&str]) -> Result<i32> {
        self.run_with_detach(config, command, true)
    }

    fn run_with_detach(
        &self,
        config: &ContainerConfig,
        command: &[&str],
        detach: bool,
    ) -> Result<i32> {
        validate_run_config(config)?;
        let program = self.resolve_runtime_program()?;
        let err_context = if detach {
            "Failed to run detached container"
        } else {
            "Failed to run container"
        };
        let status = Self::build_validated_run_command(&program, config, command, detach)
            .status()
            .context(err_context)?;
        Ok(status.code().unwrap_or(1))
    }

    /// Build the `docker/podman run` command for `config`.
    ///
    /// # Security
    /// Image, container name, workdir, environment pairs, and volume mounts are
    /// validated against strict allowlists before they reach the runtime argv.
    #[cfg(test)]
    fn build_run_command(
        &self,
        config: &ContainerConfig,
        command: &[&str],
        detach: bool,
    ) -> Result<Command> {
        validate_run_config(config)?;
        Ok(Self::build_validated_run_command(
            Path::new(self.runtime.command()),
            config,
            command,
            detach,
        ))
    }

    fn build_validated_run_command(
        program: &Path,
        config: &ContainerConfig,
        command: &[&str],
        detach: bool,
    ) -> Command {
        let mut cmd = Command::new(program);
        cmd.arg("run");

        if detach {
            cmd.arg("--detach");
        }

        if config.rm {
            cmd.arg("--rm");
        }

        if config.interactive && !detach {
            cmd.arg("-it");
        }

        if let Some(ref name) = config.name {
            cmd.args(["--name", name]);
        }

        if let Some(ref workdir) = config.workdir {
            cmd.args(["-w", workdir]);
        }

        for (key, value) in &config.env {
            cmd.args(["-e", &format!("{key}={value}")]);
        }

        for (host, container) in &config.volumes {
            cmd.args(["-v", &format!("{host}:{container}")]);
        }

        cmd.arg("--");
        cmd.arg(&config.image);
        cmd.args(command);

        cmd
    }

    /// Run an interactive shell in a container
    pub fn shell(&self, config: &ContainerConfig) -> Result<i32> {
        self.run(config, &[detect_container_shell(&config.image)])
    }

    /// Execute a command in a running container
    pub fn exec(&self, container: &str, command: &[&str], interactive: bool) -> Result<i32> {
        // SECURITY: Validate container name
        crate::core::security::validate_package_name(container)?;

        let mut cmd = Command::new(self.resolve_runtime_program()?);
        cmd.arg("exec");

        if interactive {
            cmd.arg("-it");
        }

        cmd.arg("--");
        cmd.arg(container);
        cmd.args(command);

        let status = cmd.status().context("Failed to exec in container")?;
        Ok(status.code().unwrap_or(1))
    }

    /// Build a container image with advanced options
    pub fn build_with_options(
        &self,
        dockerfile: &Path,
        tag: &str,
        context: &Path,
        no_cache: bool,
        build_args: &[String],
        target: Option<&str>,
    ) -> Result<()> {
        // SECURITY: Same input hygiene as `run`: the tag follows the
        // image-reference grammar (`registry:port/name:tag` legitimately
        // contains ':'), and a multi-stage target must be a plain stage name.
        // See <https://docs.docker.com/build/building/multi-stage/>.
        crate::core::security::validate_image_ref(tag)?;
        if let Some(t) = target {
            crate::core::security::validate_package_name(t)?;
        }
        for arg in build_args {
            if arg.chars().any(char::is_control) {
                anyhow::bail!("Invalid build argument {arg:?}: control characters are not allowed");
            }
        }
        // The dockerfile must be a relative path inside the build context and
        // the context itself must not escape through `..` components.
        let dockerfile_str = dockerfile.to_string_lossy();
        crate::core::security::validate_relative_path(&dockerfile_str)?;
        if context
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            anyhow::bail!(
                "Invalid build context {:?}: '..' is not allowed",
                context.to_string_lossy()
            );
        }

        let reviewed = ReviewedGeneratedBuild::prepare(
            self.runtime,
            dockerfile,
            tag,
            context,
            no_cache,
            build_args,
            target,
        )?;
        // Enforce canonical containment for custom Dockerfiles as well as
        // OMG-generated recipes (CWE-59 / CWE-22): lexical relative-path
        // checks alone do not stop a symlink inside the build context from
        // resolving outside `context`.
        if reviewed.is_none() {
            match context.canonicalize() {
                Ok(canonical_context) => {
                    let dockerfile_path = if dockerfile.symlink_metadata().is_ok() {
                        dockerfile.to_path_buf()
                    } else {
                        context.join(dockerfile)
                    };
                    let canonical_dockerfile =
                        dockerfile_path.canonicalize().with_context(|| {
                            format!("Failed to canonicalize Dockerfile {}", dockerfile.display())
                        })?;
                    anyhow::ensure!(
                        canonical_context.is_dir()
                            && canonical_dockerfile.is_file()
                            && canonical_dockerfile.starts_with(&canonical_context),
                        "Dockerfile {} escapes build context {}",
                        dockerfile.display(),
                        context.display()
                    );
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && crate::core::paths::test_mode() => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to canonicalize build context {}", context.display())
                    });
                }
            }
        }
        let program = match reviewed.as_ref() {
            Some(reviewed) => reviewed.program.clone(),
            None => self.resolve_runtime_program()?,
        };
        let mut cmd = Command::new(program);
        cmd.arg("build");
        cmd.arg("-f").arg(
            reviewed
                .as_ref()
                .map_or(dockerfile, |reviewed| &reviewed.recipe_path),
        );
        cmd.args(["-t", tag]);

        if no_cache {
            cmd.arg("--no-cache");
        }

        for arg in build_args {
            cmd.args(["--build-arg", arg]);
        }

        if let Some(t) = target {
            cmd.args(["--target", t]);
        }

        if let Some(reviewed) = &reviewed {
            cmd.env_clear()
                .envs(&reviewed.environment)
                .current_dir(&reviewed.cwd);
            if self.runtime == ContainerRuntime::Podman {
                cmd.arg("--ignorefile").arg(&reviewed.ignore_path);
            }
            reviewed.verify()?;
        }

        cmd.arg("--");
        cmd.arg(
            reviewed
                .as_ref()
                .map_or(context, |reviewed| reviewed.context.as_path()),
        );

        let status = cmd.status().context("Failed to build container")?;
        if !status.success() {
            anyhow::bail!("Container build failed with exit code: {:?}", status.code());
        }
        Ok(())
    }

    /// List running containers
    pub fn list_running(&self) -> Result<Vec<ContainerInfo>> {
        let output = Command::new(self.resolve_runtime_program()?)
            .args([
                "ps",
                "--format",
                "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}",
            ])
            .output()
            .context("Failed to list containers")?;
        let output = require_successful_output(output, "Container listing")?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let containers = stdout
            .lines()
            .filter_map(|line| {
                // Sanitize runtime-reported fields against ECMA-48 escape
                // sequences and Unicode bidi overrides (Unicode TR36 / CVE-2021-42574).
                parse_listing_line(line, 4).map(|parts| ContainerInfo {
                    id: crate::cli::style::sanitize_terminal_text(parts[0]),
                    name: crate::cli::style::sanitize_terminal_text(parts[1]),
                    image: crate::cli::style::sanitize_terminal_text(parts[2]),
                    status: crate::cli::style::sanitize_terminal_text(parts[3]),
                })
            })
            .collect();

        Ok(containers)
    }

    /// Stop a running container
    pub fn stop(&self, container: &str) -> Result<()> {
        // SECURITY: Validate container name
        crate::core::security::validate_package_name(container)?;

        let status = Command::new(self.resolve_runtime_program()?)
            .args(["stop", "--", container])
            .status()
            .context("Failed to stop container")?;

        if !status.success() {
            anyhow::bail!("Failed to stop container: {container}");
        }
        Ok(())
    }

    /// Pull an image
    pub fn pull(&self, image: &str) -> Result<()> {
        // SECURITY: Validate image reference
        crate::core::security::validate_image_ref(image)?;
        if !image.contains('@') {
            eprintln!(
                "Warning: pulling '{}' by mutable tag. Pin a digest (`name@sha256:...`) for reproducible builds.",
                crate::cli::style::sanitize_terminal_text(image)
            );
        }

        let status = Command::new(self.resolve_runtime_program()?)
            .args(["pull", "--", image])
            .status()
            .context("Failed to pull image")?;

        if !status.success() {
            anyhow::bail!("Failed to pull image: {image}");
        }
        Ok(())
    }

    /// List available images
    pub fn list_images(&self) -> Result<Vec<ImageInfo>> {
        let output = Command::new(self.resolve_runtime_program()?)
            .args([
                "images",
                "--format",
                "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}",
            ])
            .output()
            .context("Failed to list images")?;
        let output = require_successful_output(output, "Image listing")?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let images = stdout
            .lines()
            .filter_map(|line| {
                // Sanitize runtime-reported fields against ECMA-48 escape
                // sequences and Unicode bidi overrides (Unicode TR36 / CVE-2021-42574).
                parse_listing_line(line, 4).map(|parts| ImageInfo {
                    repository: crate::cli::style::sanitize_terminal_text(parts[0]),
                    tag: crate::cli::style::sanitize_terminal_text(parts[1]),
                    id: crate::cli::style::sanitize_terminal_text(parts[2]),
                    size: crate::cli::style::sanitize_terminal_text(parts[3]),
                })
            })
            .collect();

        Ok(images)
    }

    /// Generate a Dockerfile for OMG development environment
    ///
    /// All interpolated inputs are validated against allowlist charsets
    /// before any formatting: `base_image` must be a plain image reference,
    /// runtime names must pass [`validate_package_name`], and versions must
    /// pass [`validate_version`]. Invalid values never reach executable text.
    /// Unsupported version requests are recorded in the result and emit a
    /// failing build step; the CLI refuses them before writing a Dockerfile.
    pub fn generate_dockerfile(
        &self,
        base_image: &str,
        runtimes: &[(&str, &str)],
        installer_digests: &InstallerDigests,
    ) -> GeneratedDockerfile {
        dockerfile::generate_dockerfile(base_image, runtimes, installer_digests)
    }
}

/// Split one tab-separated `--format` output line from the runtime.
///
/// Lines without the expected column count are reported via `tracing::warn!`
/// and skipped instead of being dropped silently.
fn parse_listing_line(line: &str, expected_columns: usize) -> Option<Vec<&str>> {
    let parts: Vec<&str> = line.split('\t').collect();
    if parts.len() < expected_columns {
        if !line.is_empty() {
            let safe_line = crate::cli::style::sanitize_terminal_text(line);
            tracing::warn!(
                "Skipping malformed runtime listing line (expected {expected_columns} columns): {safe_line:?}"
            );
        }
        return None;
    }
    Some(parts)
}

fn require_successful_output(
    output: std::process::Output,
    operation: &str,
) -> Result<std::process::Output> {
    if output.status.success() {
        return Ok(output);
    }

    // Sanitize runtime stderr before surfacing to terminals/logs
    // (ECMA-48 / Unicode TR36 / CVE-2021-42574).
    let stderr =
        crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
    anyhow::bail!(
        "{operation} failed with status {:?}: {}",
        output.status.code(),
        stderr.trim()
    );
}

/// Information about a running container
#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
}

/// Information about a container image
#[derive(Debug, Clone)]
pub struct ImageInfo {
    pub repository: String,
    pub tag: String,
    pub id: String,
    pub size: String,
}

fn development_container_name(project_dir: &Path) -> String {
    let project_name = project_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("omg");
    let mut sanitized = String::with_capacity(project_name.len().min(251));
    for character in project_name.chars() {
        if sanitized.len() >= 251 {
            break;
        }
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
            sanitized.push(character);
        } else if !sanitized.ends_with('-') {
            sanitized.push('-');
        }
    }
    let sanitized = sanitized.trim_matches(['.', '_', '-']);
    let project_name = if sanitized.is_empty() {
        "omg"
    } else {
        sanitized
    };
    format!("{project_name}-dev")
}

fn validate_run_config(config: &ContainerConfig) -> Result<()> {
    crate::core::security::validate_image_ref(&config.image)?;
    if let Some(ref name) = config.name {
        crate::core::security::validate_package_name(name)?;
    }
    if let Some(ref workdir) = config.workdir {
        anyhow::ensure!(
            !workdir.is_empty() && !workdir.chars().any(char::is_control),
            "Invalid container workdir {workdir:?}: must be non-empty without control characters"
        );
    }
    for (key, value) in &config.env {
        anyhow::ensure!(
            !key.is_empty() && !key.contains('=') && !key.chars().any(char::is_control),
            "Invalid container environment key {key:?}"
        );
        anyhow::ensure!(
            !value.chars().any(char::is_control),
            "Invalid container environment value for {key:?}: control characters are not allowed"
        );
    }
    for (host, container) in &config.volumes {
        anyhow::ensure!(
            !host.is_empty() && !host.contains(':') && !host.chars().any(char::is_control),
            "Invalid container volume host path {host:?}"
        );
        anyhow::ensure!(
            !container.is_empty()
                && container.starts_with('/')
                && !container.contains(':')
                && !container.chars().any(char::is_control),
            "Invalid container volume target path {container:?}: must be an absolute path without ':' or control characters"
        );
    }
    Ok(())
}

/// Create a development container config for the current project
pub fn dev_container_config(project_dir: &Path) -> ContainerConfig {
    ContainerConfig {
        image: "ubuntu:24.04".to_string(),
        name: Some(development_container_name(project_dir)),
        env: vec![("TERM".to_string(), "xterm-256color".to_string())],
        volumes: vec![(project_dir.display().to_string(), "/app".to_string())],
        workdir: Some("/app".to_string()),
        rm: true,
        interactive: true,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod unit_coverage_tests {
    use super::*;

    #[test]
    fn development_container_name_truncates_and_falls_back_to_omg() {
        let long_name = "a".repeat(300);
        let truncated = development_container_name(Path::new(&long_name));
        assert_eq!(truncated.len(), 251 + "-dev".len());
        assert_eq!(development_container_name(Path::new("---")), "omg-dev");
    }

    #[test]
    fn parse_listing_line_warns_and_skips_malformed_non_empty_lines() {
        assert!(parse_listing_line("only-one-column\u{1b}[31m", 4).is_none());
        assert!(parse_listing_line("", 4).is_none());
    }

    #[test]
    #[serial_test::serial]
    fn build_with_options_rejects_control_args_parent_context_and_missing_paths() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let dir = tempfile::tempdir().expect("temp dir");

        let err = manager
            .build_with_options(
                Path::new("Dockerfile"),
                "fixture:tag",
                dir.path(),
                false,
                &["BAD=val\n".to_string()],
                None,
            )
            .expect_err("control char in build arg");
        assert!(err.to_string().contains("control characters"));

        let err = manager
            .build_with_options(
                Path::new("Dockerfile"),
                "fixture:tag",
                Path::new("../escape"),
                false,
                &[],
                None,
            )
            .expect_err("parent dir in context");
        assert!(err.to_string().contains("'..' is not allowed"));

        let err = manager
            .build_with_options(
                Path::new("missing.Dockerfile"),
                "fixture:tag",
                dir.path(),
                false,
                &[],
                None,
            )
            .expect_err("missing dockerfile in existing context");
        assert!(
            err.to_string()
                .contains("Failed to canonicalize Dockerfile")
        );

        let missing_ctx = dir.path().join("no-such-context");
        temp_env::with_var_unset("OMG_TEST_MODE", || {
            let err = manager
                .build_with_options(
                    Path::new("Dockerfile"),
                    "fixture:tag",
                    &missing_ctx,
                    false,
                    &[],
                    None,
                )
                .expect_err("missing context outside test mode");
            assert!(
                err.to_string()
                    .contains("Failed to canonicalize build context")
            );
        });
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn build_run_command_validates_volumes_workdir_and_env() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let valid = ContainerConfig {
            image: "ubuntu:24.04".into(),
            name: Some("dev-box".into()),
            env: vec![("APP_ENV".into(), "prod".into())],
            volumes: vec![("/srv/project".into(), "/app".into())],
            workdir: Some("/app".into()),
            rm: true,
            interactive: false,
        };
        assert!(
            manager
                .build_run_command(&valid, &["echo", "ok"], false)
                .is_ok()
        );

        for bad_vol in [
            ("", "/app"),
            ("/srv/project", ""),
            ("/srv/project:ro", "/app"),
            ("/srv/project", "/app:rw"),
            ("/srv/project", "relative/app"),
            ("/srv/proj\0ect", "/app"),
            ("/srv/project", "/app\n"),
        ] {
            let mut cfg = valid.clone();
            cfg.volumes = vec![(bad_vol.0.into(), bad_vol.1.into())];
            assert!(
                manager.build_run_command(&cfg, &["true"], false).is_err(),
                "expected volume rejection for {bad_vol:?}"
            );
        }

        for bad_workdir in ["", "/app\0", "/app\n"] {
            let mut cfg = valid.clone();
            cfg.workdir = Some(bad_workdir.into());
            assert!(
                manager.build_run_command(&cfg, &["true"], false).is_err(),
                "expected workdir rejection for {bad_workdir:?}"
            );
        }

        for bad_env in [
            ("", "val"),
            ("A=B", "val"),
            ("KEY\0", "val"),
            ("KEY\n", "val"),
            ("KEY", "val\0"),
            ("KEY", "val\n"),
        ] {
            let mut cfg = valid.clone();
            cfg.env = vec![(bad_env.0.into(), bad_env.1.into())];
            assert!(
                manager.build_run_command(&cfg, &["true"], false).is_err(),
                "expected env rejection for {bad_env:?}"
            );
        }
    }

    #[test]
    fn runtime_program_resolution_checks_trusted_paths_when_not_in_test_mode() {
        assert!(!is_program_available("omg_nonexistent_runtime_xyz", false));
        let _ = is_program_available("sh", false);
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let _ = manager.resolve_runtime_program_with(false);
    }
}
