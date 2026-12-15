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
#[cfg(test)]
use self::review::{GENERATED_RECIPE_MARKER, generated_recipe};
use self::review::ReviewedGeneratedBuild;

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
        Command::new(self.command())
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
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

    /// Run a command in a container and wait for it to exit
    pub fn run(&self, config: &ContainerConfig, command: &[&str]) -> Result<i32> {
        let status = self
            .build_run_command(config, command, false)?
            .status()
            .context("Failed to run container")?;
        Ok(status.code().unwrap_or(1))
    }

    /// Start a command in a background (detached) container.
    ///
    /// Unlike [`ContainerManager::run`], this passes `--detach` so the caller
    /// returns immediately; the runtime prints the container ID on stdout.
    /// See <https://docs.docker.com/reference/cli/docker/container/run/>.
    pub fn run_detached(&self, config: &ContainerConfig, command: &[&str]) -> Result<i32> {
        let status = self
            .build_run_command(config, command, true)?
            .status()
            .context("Failed to run detached container")?;
        Ok(status.code().unwrap_or(1))
    }

    /// Build the `docker/podman run` command for `config`.
    ///
    /// # Security
    /// Image and container names are validated against the shared allowlists
    /// before they ever reach the runtime argv. Image references legitimately
    /// contain ':' (tags/digests), so they need the image-reference grammar,
    /// not the package-name charset.
    fn build_run_command(
        &self,
        config: &ContainerConfig,
        command: &[&str],
        detach: bool,
    ) -> Result<Command> {
        crate::core::security::validate_image_ref(&config.image)?;
        if let Some(ref name) = config.name {
            crate::core::security::validate_package_name(name)?;
        }

        let mut cmd = Command::new(self.runtime.command());
        cmd.arg("run");

        if detach {
            cmd.arg("--detach");
        }

        if config.rm {
            cmd.arg("--rm");
        }

        if config.interactive && !detach {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                cmd.arg("-it");
            } else {
                cmd.arg("-i");
            }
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

        Ok(cmd)
    }

    /// Run an interactive shell in a container
    pub fn shell(&self, config: &ContainerConfig) -> Result<i32> {
        self.run(config, &[detect_container_shell(&config.image)])
    }

    /// Execute a command in a running container
    pub fn exec(&self, container: &str, command: &[&str], interactive: bool) -> Result<i32> {
        // SECURITY: Validate container name
        crate::core::security::validate_package_name(container)?;

        let mut cmd = Command::new(self.runtime.command());
        cmd.arg("exec");

        if interactive {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                cmd.arg("-it");
            } else {
                cmd.arg("-i");
            }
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
        let mut cmd = reviewed.as_ref().map_or_else(
            || Command::new(self.runtime.command()),
            |reviewed| Command::new(&reviewed.program),
        );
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
        let output = Command::new(self.runtime.command())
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
                parse_listing_line(line, 4).map(|parts| ContainerInfo {
                    id: parts[0].to_string(),
                    name: parts[1].to_string(),
                    image: parts[2].to_string(),
                    status: parts[3].to_string(),
                })
            })
            .collect();

        Ok(containers)
    }

    /// Stop a running container
    pub fn stop(&self, container: &str) -> Result<()> {
        // SECURITY: Validate container name
        crate::core::security::validate_package_name(container)?;

        let status = Command::new(self.runtime.command())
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
                "Warning: pulling '{image}' by mutable tag. Pin a digest (`name@sha256:...`) for reproducible builds."
            );
        }

        let status = Command::new(self.runtime.command())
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
        let output = Command::new(self.runtime.command())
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
                parse_listing_line(line, 4).map(|parts| ImageInfo {
                    repository: parts[0].to_string(),
                    tag: parts[1].to_string(),
                    id: parts[2].to_string(),
                    size: parts[3].to_string(),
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
            tracing::warn!(
                "Skipping malformed runtime listing line (expected {expected_columns} columns): {line:?}"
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

    let stderr = String::from_utf8_lossy(&output.stderr);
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
