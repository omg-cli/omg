//! Container runtime integration (Docker/Podman)
//!
//! Provides:
//! - Auto-detection of Docker or Podman
//! - Run commands in containers with OMG environment
//! - Build development containers with runtime versions
//! - Interactive shell access to containers

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::{Command, Stdio};

const GENERATED_RECIPE_MARKER: &str = "# OMG Development Environment";

struct ReviewedGeneratedBuild {
    _directory: tempfile::TempDir,
    original: std::path::PathBuf,
    recipe: String,
    recipe_path: std::path::PathBuf,
    ignore_path: std::path::PathBuf,
    ignore: String,
    ignore_sources: Vec<(std::path::PathBuf, Option<String>)>,
    context: std::path::PathBuf,
    cwd: std::path::PathBuf,
    program: std::path::PathBuf,
    program_sha256: String,
    environment: std::collections::BTreeMap<String, String>,
    review: crate::core::security::package_review::PackageReview,
    source: crate::core::security::vulnerability::VulnerabilityScanner,
}

fn generated_recipe(path: &Path) -> Result<Option<String>> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    let Ok(file) = options.open(path) else {
        return Ok(None);
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut prefix = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut prefix)?;
    if !prefix
        .split(|byte| *byte == b'\n')
        .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == GENERATED_RECIPE_MARKER.as_bytes())
    {
        return Ok(None);
    }
    let recipe = crate::config::mise_env::read_bounded_regular_file(path)?
        .context("OMG-generated recipe disappeared before review")?;
    anyhow::ensure!(
        recipe.lines().any(|line| line == GENERATED_RECIPE_MARKER),
        "OMG-generated recipe changed before review"
    );
    Ok(Some(recipe))
}

impl ReviewedGeneratedBuild {
    fn prepare(
        runtime: ContainerRuntime,
        dockerfile: &Path,
        tag: &str,
        context: &Path,
        no_cache: bool,
        build_args: &[String],
        target: Option<&str>,
    ) -> Result<Option<Self>> {
        use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
        use sha2::{Digest as _, Sha256};
        let Some(recipe) = generated_recipe(dockerfile)? else {
            return Ok(None);
        };
        crate::core::security::policy::require_native_plan_support("OMG-generated container")?;
        let cwd = std::env::current_dir()?.canonicalize()?;
        let original = dockerfile.canonicalize()?;
        let context = context.canonicalize()?;
        anyhow::ensure!(
            context.is_dir() && original.starts_with(&context),
            "OMG-generated recipes require a local build context containing the recipe"
        );
        anyhow::ensure!(
            runtime != ContainerRuntime::Podman
                || original.extension().is_none_or(|ext| ext != "in"),
            "Reviewed OMG recipes cannot use Podman .in preprocessing; use a plain generated Dockerfile"
        );
        let filename = original
            .file_name()
            .and_then(|name| name.to_str())
            .context("OMG-generated recipe filename must be UTF-8")?;
        let specific = |suffix: &str| original.with_file_name(format!("{filename}.{suffix}"));
        let priorities = match runtime {
            ContainerRuntime::Docker => {
                vec![specific("dockerignore"), context.join(".dockerignore")]
            }
            ContainerRuntime::Podman => vec![
                context.join(".containerignore"),
                context.join(".dockerignore"),
                specific("dockerignore"),
                specific("containerignore"),
            ],
        };
        let mut ignore_sources = Vec::new();
        let mut ignore = String::new();
        for path in priorities {
            let value = crate::config::mise_env::read_bounded_regular_file(&path)?;
            let found = value.is_some();
            if let Some(content) = &value {
                ignore.clone_from(content);
            }
            ignore_sources.push((path, value));
            if found {
                break;
            }
        }
        let directory = tempfile::Builder::new()
            .prefix("omg-container-review-")
            .tempdir()?;
        anyhow::ensure!(
            !directory.path().canonicalize()?.starts_with(&context),
            "Reviewed container snapshots require a temporary directory outside the build context"
        );
        let recipe_path = directory.path().join(filename);
        let ignore_path = directory.path().join(format!("{filename}.dockerignore"));
        std::fs::write(&recipe_path, &recipe)?;
        std::fs::write(&ignore_path, &ignore)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&recipe_path, &ignore_path] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
            }
        }
        let program = which::which(runtime.command())?.canonicalize()?;
        let program_sha256 = crate::runtimes::security::file_digest(&program, 512 * 1024 * 1024)?.0;
        let mut environment = std::env::vars_os()
            .map(|(key, value)| {
                Ok((
                    key.into_string().map_err(|_| {
                        anyhow::anyhow!("Generated build environment key is not UTF-8")
                    })?,
                    value.into_string().map_err(|_| {
                        anyhow::anyhow!("Generated build environment value is not UTF-8")
                    })?,
                ))
            })
            .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
        if runtime == ContainerRuntime::Docker {
            environment.insert("DOCKER_BUILDKIT".into(), "1".into());
        }
        let environment_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&environment)?));
        let recipe_sha256 = hex::encode(Sha256::digest(recipe.as_bytes()));
        let images = recipe
            .lines()
            .filter(|line| line.trim_start().starts_with("FROM "))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            !images.is_empty(),
            "OMG-generated recipe has no base image declaration"
        );
        let image_labels = images
            .iter()
            .map(|line| {
                line.split_whitespace()
                    .nth(1)
                    .filter(|image| crate::core::security::validate_image_ref(image).is_ok())
                    .unwrap_or("unresolved image reference")
            })
            .collect::<Vec<_>>();
        let transaction = serde_json::to_string(&serde_json::json!({
            "kind":"omg-generated-container-v1", "recipe":original,"recipe_sha256":recipe_sha256,
            "context":context,"cwd":cwd,"runtime":runtime,"program":program,"program_sha256":program_sha256,
            "images":images,"tag":tag,"target":target,"no_cache":no_cache,"build_args":build_args,
            "environment_sha256":environment_sha256,"ignore_sources":ignore_sources,
        }))?;
        let gaps = vec![
            format!("OMG-generated recipe: {}. Declared base image(s): {}. Output tag: {tag}. Stage: {}. Cache disabled: {no_cache}.", original.display(), image_labels.join("; "), target.unwrap_or("default")),
            "Base-image layers, distribution package resolution, installed runtime versions and transitive dependencies have no resolved CVE assessment for this build. Known package restrictions cannot be evaluated against an unresolved package inventory.".into(),
            "Installer checksums authenticate downloaded bytes; they do not establish CVE coverage or protection against undisclosed zero-days. Mutable image tags, remote repository results and copied project files remain unassessed. Accepting this recipe keeps coverage UNKNOWN.".into(),
        ];
        let package = SecurityPackage {
            name: "omg-generated-container".into(),
            version: "unresolved".into(),
            origin: SecurityOrigin::Unknown,
            architecture: None,
            advisory_source: None,
            description: String::new(),
            licenses: Vec::new(),
        };
        let source = crate::core::security::vulnerability::VulnerabilityScanner::new();
        let review = crate::core::security::package_review::review(
            &[package],
            &transaction,
            &gaps,
            &source,
        )?;
        Ok(Some(Self {
            _directory: directory,
            original,
            recipe,
            recipe_path,
            ignore_path,
            ignore,
            ignore_sources,
            context,
            cwd,
            program,
            program_sha256,
            environment,
            review,
            source,
        }))
    }

    fn verify(&self) -> Result<()> {
        self.review.verify(&self.source)?;
        anyhow::ensure!(
            generated_recipe(&self.original)?.as_deref() == Some(self.recipe.as_str())
                && self.context.canonicalize()? == self.context
                && self.cwd.canonicalize()? == self.cwd
                && crate::config::mise_env::read_bounded_regular_file(&self.recipe_path)?
                    .as_deref()
                    == Some(self.recipe.as_str())
                && crate::config::mise_env::read_bounded_regular_file(&self.ignore_path)?
                    .as_deref()
                    == Some(self.ignore.as_str())
                && crate::runtimes::security::file_digest(&self.program, 512 * 1024 * 1024)?.0
                    == self.program_sha256,
            "Generated container recipe, builder or review snapshot changed; review the build again"
        );
        for (path, expected) in &self.ignore_sources {
            anyhow::ensure!(
                crate::config::mise_env::read_bounded_regular_file(path)? == *expected,
                "Container ignore rules changed after review; review the build again"
            );
        }
        crate::core::security::policy::require_native_plan_support("OMG-generated container")?;
        Ok(())
    }
}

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

        if config.interactive {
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
        // the context itself must not escape through `..`.
        let dockerfile_str = dockerfile.to_string_lossy();
        crate::core::security::validate_relative_path(&dockerfile_str)?;
        let context_str = context.to_string_lossy();
        if context_str.contains("..") {
            anyhow::bail!("Invalid build context {context_str:?}: '..' is not allowed");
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
        let base_image = normalized_base_image(base_image);

        use std::fmt::Write as _;

        let mut dockerfile = format!("FROM {base_image}\n\n");
        dockerfile.push_str(GENERATED_RECIPE_MARKER);
        dockerfile.push('\n');
        dockerfile.push_str("LABEL maintainer=\"OMG Team\"\n\n");
        let mut unpinned_urls = Vec::new();
        let mut runtime_errors = Vec::new();

        // Install common dependencies based on base image
        if image_family(base_image) == ImageFamily::Debian {
            dockerfile.push_str("RUN apt-get update && apt-get install -y \\\n");
            dockerfile.push_str("    curl wget git build-essential ca-certificates \\\n");
            dockerfile.push_str("    && rm -rf /var/lib/apt/lists/*\n\n");
        } else if image_family(base_image) == ImageFamily::Arch {
            dockerfile.push_str("RUN pacman -Syu --noconfirm && pacman -S --noconfirm \\\n");
            dockerfile.push_str("    curl wget git base-devel\n\n");
        } else if image_family(base_image) == ImageFamily::Alpine {
            dockerfile.push_str("RUN apk add --no-cache \\\n");
            dockerfile.push_str("    curl wget git build-base\n\n");
        } else if image_family(base_image) == ImageFamily::Fedora {
            dockerfile.push_str("RUN dnf install -y curl wget git gcc gcc-c++ make ca-certificates && dnf clean all\n\n");
        }

        // Install runtimes
        for (runtime, version) in runtimes {
            if let Err(error) = crate::core::security::validate_package_name(runtime) {
                tracing::warn!("Skipping runtime {runtime:?} in generated Dockerfile: {error}");
                runtime_errors.push(format!("Invalid runtime name {runtime:?}: {error}"));
                dockerfile
                    .push_str("RUN printf '%s\\n' 'OMG invalid runtime request' >&2; exit 1\n\n");
                continue;
            }
            let version = version
                .strip_prefix('v')
                .or_else(|| version.strip_prefix('V'))
                .filter(|numeric| {
                    numeric.split('.').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
                })
                .unwrap_or(version);
            let version = if version.is_empty() {
                String::new()
            } else if let Err(error) = crate::core::security::validate_version(version) {
                runtime_errors.push(format!(
                    "{runtime}: unsupported version request {version:?}: {error}; use a numeric pin or system"
                ));
                push_runtime_request_failure(&mut dockerfile, runtime);
                continue;
            } else {
                version.to_string()
            };
            let version = version.as_str();
            if version == "system" && !push_package_install_supported(base_image) {
                runtime_errors.push(format!(
                    "{runtime}: no system package installer for base image {base_image}"
                ));
                push_runtime_request_failure(&mut dockerfile, runtime);
                continue;
            }
            let version_check = match runtime_version_check(runtime, version) {
                Ok(check) => check,
                Err(error) => {
                    runtime_errors.push(error.to_string());
                    push_runtime_request_failure(&mut dockerfile, runtime);
                    continue;
                }
            };
            if version == "system"
                && let Some(package) = runtime_system_package(base_image, runtime, version)
            {
                let _ = writeln!(
                    dockerfile,
                    "# {runtime}: distribution default (no version pin)"
                );
                push_package_install(&mut dockerfile, base_image, &package);
                continue;
            }
            if *runtime == "go" && !is_debian_base(base_image) {
                runtime_errors.push(
                    "Go container archives require Debian amd64; use system or a custom Dockerfile"
                        .to_string(),
                );
                push_runtime_request_failure(&mut dockerfile, runtime);
                continue;
            }
            if !is_debian_base(base_image)
                && let Some(package) = runtime_system_package(base_image, runtime, version)
            {
                let _ = writeln!(
                    dockerfile,
                    "# {runtime}: distribution default; required version {version}"
                );
                push_package_install(&mut dockerfile, base_image, &package);
                if let Some(check) = &version_check {
                    let _ = writeln!(dockerfile, "{check}\n");
                }
                continue;
            }
            match *runtime {
                "node" => {
                    dockerfile.push_str("# Install Node.js\n");
                    dockerfile.push_str("ENV NODE_VERSION=");
                    // NodeSource accepts numeric majors. Only an unspecified
                    // legacy request uses the fixed fallback; unresolved aliases
                    // have already been refused above.
                    let node_major = version
                        .split('.')
                        .next()
                        .filter(|major| {
                            !major.is_empty() && major.chars().all(|c| c.is_ascii_digit())
                        })
                        .unwrap_or("20");
                    dockerfile.push_str(node_major);
                    dockerfile.push('\n');
                    let setup_url = format!("https://deb.nodesource.com/setup_{node_major}.x");
                    let digest_check = digest_check_line(
                        &setup_url,
                        installer_digests,
                        &mut unpinned_urls,
                        "/tmp/nodesource-setup.sh",
                    );
                    if digest_check.is_none() {
                        push_unpinned_warning(&mut dockerfile, &setup_url);
                    }
                    let _ = writeln!(
                        dockerfile,
                        "RUN curl -fsSL -o /tmp/nodesource-setup.sh {setup_url} \\"
                    );
                    if let Some(line) = digest_check {
                        let _ = writeln!(dockerfile, "{line}");
                    }
                    dockerfile.push_str("    && bash /tmp/nodesource-setup.sh \\\n");
                    dockerfile.push_str("    && rm -f /tmp/nodesource-setup.sh \\\n");
                    dockerfile.push_str("    && apt-get install -y nodejs \\\n");
                    dockerfile.push_str("    && rm -rf /var/lib/apt/lists/*\n\n");
                }
                "python" => {
                    dockerfile.push_str("# Install Python (distribution default)\n");
                    let _ = writeln!(dockerfile, "# Required Python version: {version}");
                    dockerfile.push_str("RUN apt-get update && apt-get install -y \\\n");
                    dockerfile.push_str("    python3 python3-pip python3-venv \\\n");
                    dockerfile.push_str("    && rm -rf /var/lib/apt/lists/* \\\n");
                    dockerfile.push_str("    && ln -sf /usr/bin/python3 /usr/bin/python\n\n");
                }
                "rust" => {
                    dockerfile.push_str("# Install Rust\n");
                    dockerfile.push_str("ENV RUSTUP_HOME=/usr/local/rustup \\\n");
                    dockerfile.push_str("    CARGO_HOME=/usr/local/cargo \\\n");
                    dockerfile.push_str("    PATH=/usr/local/cargo/bin:$PATH\n");
                    // rustup requires a non-empty toolchain name; fall back to
                    // the stable channel for unspecified/symbolic versions.
                    // https://rust-lang.github.io/rustup/concepts/toolchains.html
                    let toolchain = match version {
                        "" | "latest" => "stable",
                        other => other,
                    };
                    const RUSTUP_INIT_URL: &str = "https://sh.rustup.rs";
                    let digest_check = digest_check_line(
                        RUSTUP_INIT_URL,
                        installer_digests,
                        &mut unpinned_urls,
                        "/tmp/omg-rustup-init.sh",
                    );
                    if digest_check.is_none() {
                        push_unpinned_warning(&mut dockerfile, RUSTUP_INIT_URL);
                    }
                    let _ = writeln!(
                        dockerfile,
                        "RUN curl --proto '=https' --tlsv1.2 -sSf -o /tmp/omg-rustup-init.sh \\"
                    );
                    let _ = writeln!(dockerfile, "    {RUSTUP_INIT_URL} \\");
                    if let Some(line) = digest_check {
                        let _ = writeln!(dockerfile, "{line}");
                    }
                    let _ = writeln!(
                        dockerfile,
                        "    && sh /tmp/omg-rustup-init.sh -y --default-toolchain {toolchain} \\"
                    );
                    dockerfile.push_str("    && rm -f /tmp/omg-rustup-init.sh\n\n");
                }
                "go" => {
                    dockerfile.push_str("# Install Go\n");
                    dockerfile.push_str("RUN arch=\"$(dpkg --print-architecture)\" && test \"$arch\" = amd64 || { printf '%s\\n' 'OMG Go archive requires Debian amd64; use a system provider or custom Dockerfile' >&2; exit 1; }\n");
                    // The tarball URL embeds the version, so it must be a real
                    // release number, never empty or "latest".
                    // https://go.dev/doc/install
                    let go_ver = if version.is_empty() || version == "latest" {
                        "1.22.0"
                    } else {
                        version
                    };
                    dockerfile.push_str("ENV GO_VERSION=");
                    dockerfile.push_str(go_ver);
                    dockerfile.push('\n');
                    let go_url = format!("https://go.dev/dl/go{go_ver}.linux-amd64.tar.gz");
                    let digest_check = digest_check_line(
                        &go_url,
                        installer_digests,
                        &mut unpinned_urls,
                        "/tmp/omg-go.tar.gz",
                    );
                    if digest_check.is_none() {
                        push_unpinned_warning(&mut dockerfile, &go_url);
                    }
                    let _ = writeln!(
                        dockerfile,
                        "RUN curl -fsSL -o /tmp/omg-go.tar.gz {go_url} \\"
                    );
                    if let Some(line) = digest_check {
                        let _ = writeln!(dockerfile, "{line}");
                    }
                    dockerfile.push_str("    && tar -C /usr/local -xzf /tmp/omg-go.tar.gz \\\n");
                    dockerfile.push_str("    && rm -f /tmp/omg-go.tar.gz \\\n");
                    dockerfile.push_str("    && ln -sf /usr/local/go/bin/go /usr/local/bin/go\n");
                    dockerfile.push_str("ENV PATH=$PATH:/usr/local/go/bin\n\n");
                }
                "bun" => {
                    dockerfile.push_str("# Install Bun\n");
                    const BUN_INSTALL_URL: &str = "https://bun.sh/install";
                    let digest_check = digest_check_line(
                        BUN_INSTALL_URL,
                        installer_digests,
                        &mut unpinned_urls,
                        "/tmp/omg-bun-install.sh",
                    );
                    if digest_check.is_none() {
                        push_unpinned_warning(&mut dockerfile, BUN_INSTALL_URL);
                    }
                    let _ = writeln!(
                        dockerfile,
                        "RUN curl -fsSL -o /tmp/omg-bun-install.sh {BUN_INSTALL_URL} \\"
                    );
                    if let Some(line) = digest_check {
                        let _ = writeln!(dockerfile, "{line}");
                    }
                    dockerfile.push_str("    && bash /tmp/omg-bun-install.sh \\\n");
                    dockerfile.push_str("    && rm -f /tmp/omg-bun-install.sh\n");
                    dockerfile.push_str("ENV PATH=$PATH:/root/.bun/bin\n\n");
                }
                "java" => {
                    dockerfile.push_str("# Install Java\n");
                    let java_pkg = version
                        .split('.')
                        .next()
                        .filter(|major| {
                            !major.is_empty() && major.chars().all(|c| c.is_ascii_digit())
                        })
                        .map_or_else(
                            || "default-jdk".to_string(),
                            |major| format!("openjdk-{major}-jdk"),
                        );
                    dockerfile.push_str("RUN apt-get update && apt-get install -y ");
                    dockerfile.push_str(&java_pkg);
                    dockerfile.push_str(" \\\n");
                    dockerfile.push_str("    && rm -rf /var/lib/apt/lists/*\n\n");
                }
                "ruby" => {
                    dockerfile.push_str("# Install Ruby\n");
                    let ruby_components: Vec<&str> = version
                        .split('.')
                        .take(2)
                        .filter(|component| {
                            !component.is_empty() && component.chars().all(|c| c.is_ascii_digit())
                        })
                        .collect();
                    let ruby_pkg = if ruby_components.is_empty() {
                        "ruby-full".to_string()
                    } else {
                        format!("ruby{}", ruby_components.join("."))
                    };
                    dockerfile.push_str("RUN apt-get update && apt-get install -y ");
                    dockerfile.push_str(&ruby_pkg);
                    dockerfile.push_str(" \\\n");
                    dockerfile.push_str("    && rm -rf /var/lib/apt/lists/*\n\n");
                }
                _ => {
                    // Attempt to install as system package based on distribution
                    push_package_install(&mut dockerfile, base_image, runtime);
                    if !push_package_install_supported(base_image) {
                        use std::fmt::Write as _;
                        let _ = writeln!(
                            dockerfile,
                            "# Please manually install {runtime} {version} using your distribution's package manager"
                        );
                    }
                }
            }
            if let Some(check) = version_check {
                let _ = writeln!(dockerfile, "{check}\n");
            }
        }

        dockerfile.push_str("WORKDIR /app\n\n");
        dockerfile.push_str("# Copy project files\n");
        dockerfile.push_str("COPY . .\n\n");
        dockerfile.push_str("CMD [\"/bin/bash\"]\n");

        GeneratedDockerfile {
            content: dockerfile,
            unpinned_urls,
            runtime_errors,
        }
    }
}

/// A generated Dockerfile plus the remote content it would execute without
/// a pinned digest.
#[derive(Debug, Clone)]
pub struct GeneratedDockerfile {
    /// The Dockerfile text.
    pub content: String,
    /// Installer URLs executed WITHOUT digest verification because no
    /// digest was supplied. `omg container init` resolves these and
    /// regenerates; a non-empty list after regeneration is refused.
    pub unpinned_urls: Vec<String>,
    /// Runtime requests that the generated installation cannot enforce.
    /// The CLI refuses output containing these; direct callers also receive
    /// an explicit failing build step.
    pub runtime_errors: Vec<String>,
}

fn push_runtime_request_failure(dockerfile: &mut String, runtime: &str) {
    use std::fmt::Write as _;
    let _ = writeln!(
        dockerfile,
        "RUN printf '%s\\n' 'OMG cannot satisfy runtime version request for {runtime}' >&2; exit 1\n"
    );
}

fn runtime_version_check(runtime: &str, version: &str) -> Result<Option<String>> {
    anyhow::ensure!(
        version != "default",
        "{runtime}: unresolved container default; choose an explicit version or system"
    );
    anyhow::ensure!(
        runtime != "rust" || version != "system",
        "Rust container system requests are unsupported; choose an explicit toolchain or a custom Dockerfile"
    );
    if version.is_empty() || version == "system" || runtime == "rust" {
        return Ok(None);
    }
    let command = match runtime {
        "node" => "node -p 'process.versions.node'",
        "python" => "python3 -c 'import platform; print(platform.python_version())'",
        "go" => {
            "raw=\"$(go version)\" && printf '%s\\n' \"$raw\" | awk '{sub(/^go/, \"\", $3); print $3}'"
        }
        "ruby" => "ruby -e 'puts RUBY_VERSION'",
        "bun" => "bun --version",
        "java" => {
            "raw=\"$(java -version 2>&1)\" && printf '%s\\n' \"$raw\" | awk 'NR == 1 {gsub(/\"/, \"\", $3); sub(/^1\\./, \"\", $3); print $3}'"
        }
        _ if version == "latest" => return Ok(None),
        _ => anyhow::bail!(
            "Cannot verify container runtime {runtime} version {version}; use a custom Dockerfile or system"
        ),
    };
    let version = version
        .strip_prefix('v')
        .or_else(|| version.strip_prefix('V'))
        .unwrap_or(version);
    let components: Vec<_> = version.split('.').collect();
    anyhow::ensure!(
        (1..=3).contains(&components.len())
            && components
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
        "{runtime}: unsupported version request {version:?}; use a numeric pin or system"
    );
    if runtime == "go" {
        anyhow::ensure!(
            components.len() == 3,
            "Go container pins require an exact X.Y.Z release, found {version}; use an exact pin or system"
        );
    }
    let pattern = if components.len() == 3 {
        version.to_string()
    } else {
        format!("{version}|{version}.*")
    };
    Ok(Some(format!(
        "RUN actual=\"$({command})\" && case \"$actual\" in {pattern}) ;; *) printf '%s\\n' 'OMG runtime version mismatch: {runtime} must satisfy {version}' >&2; exit 1 ;; esac"
    )))
}

/// SHA-256 digests for remote installer content a generated Dockerfile
/// executes, keyed by URL. Captured over TLS at generation time so the
/// root build step can prove it re-downloads the exact same bytes.
pub type InstallerDigests = std::collections::BTreeMap<String, String>;

/// Entries that keep untracked credentials and repository internals out of
/// the build context of a generated dev-container image.
pub(crate) const DOCKERIGNORE_ENTRIES: &[&str] = &[
    ".git",
    ".env",
    ".env.*",
    "!.env.example",
    "*.pem",
    "*.key",
    "id_rsa*",
    ".omg/",
];

const DOCKERIGNORE_MARKER: &str = "# added by omg container init";

/// Ensure `.dockerignore` excludes credentials and repository internals.
///
/// `COPY . .` in a generated Dockerfile ships the whole directory into the
/// image; without ignore rules, untracked secrets (`.env`, key files) and
/// the repository history (`.git/`) are embedded in every build. An
/// existing file is preserved and a final protection block is appended after
/// user negations, including a Dockerfile-specific override when present.
///
/// # Errors
///
/// Returns errors from reading or writing `.dockerignore`.
pub(crate) fn ensure_dockerignore(root: &Path) -> Result<()> {
    ensure_dockerignore_file(&root.join(".dockerignore"), true)?;
    // BuildKit gives this file precedence over the root ignore file.
    ensure_dockerignore_file(&root.join("Dockerfile.omg.dockerignore"), false)?;
    // Podman prefers .containerignore over .dockerignore.
    ensure_dockerignore_file(&root.join(".containerignore"), false)
}

fn ensure_dockerignore_file(ignore_path: &Path, create: bool) -> Result<()> {
    use std::fmt::Write as _;
    let existing = crate::config::mise_env::read_bounded_regular_file(ignore_path)?;
    if existing.is_none() && !create {
        return Ok(());
    }
    let existing = existing.unwrap_or_default();
    // Docker applies the last matching rule. Only a complete trailing block
    // can establish protection in the presence of arbitrary user negations.
    let mut protection = format!("{DOCKERIGNORE_MARKER}\n");
    for entry in DOCKERIGNORE_ENTRIES {
        writeln!(&mut protection, "{entry}").context("Failed to format .dockerignore entry")?;
    }
    if existing.ends_with(&protection) {
        return Ok(());
    }

    let mut output = existing;
    if !output.is_empty() && !output.ends_with('\n') {
        output.push('\n');
    }
    output.push_str(&protection);
    crate::core::safe_ops::atomic_write_file_sync(ignore_path, output)
        .with_context(|| format!("Failed to write {}", ignore_path.display()))
}

/// Whether a digest string is a well-formed lowercase/uppercase hex SHA-256.
fn is_sha256_hex(digest: &str) -> bool {
    digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit())
}

/// Build the shell command that verifies a downloaded file against the
/// pinned digest for `url`, or record the URL as unpinned and return `None`.
fn digest_check_line(
    url: &str,
    digests: &InstallerDigests,
    unpinned: &mut Vec<String>,
    downloaded_path: &str,
) -> Option<String> {
    if let Some(digest) = digests.get(url).filter(|digest| is_sha256_hex(digest)) {
        Some(format!(
            "    && echo \"{digest}  {downloaded_path}\" | sha256sum -c - \\"
        ))
    } else {
        unpinned.push(url.to_string());
        None
    }
}

/// Warn about an unpinned installer.
///
/// The warning must never sit inside a backslash continuation chain: a `#`
/// line joined into a RUN command comments out everything after it.
fn push_unpinned_warning(dockerfile: &mut String, url: &str) {
    use std::fmt::Write as _;

    let _ = writeln!(
        dockerfile,
        "# WARNING: no pinned digest for {url}; this download executes unverified"
    );
}

/// Whether an image reference consists only of safe Docker-reference
/// characters. Anything else (shell metacharacters, whitespace, option-like
/// prefixes, traversal) must never reach a generated Dockerfile.
pub(crate) fn normalized_base_image(image: &str) -> &str {
    if is_safe_image_reference(image) {
        image
    } else {
        tracing::warn!("Refusing unsafe base image {image:?}; falling back to ubuntu:24.04");
        "ubuntu:24.04"
    }
}

fn is_safe_image_reference(image: &str) -> bool {
    crate::core::security::validate_image_ref(image).is_ok()
}

/// Package-manager family selected from the image repository name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageFamily {
    Debian,
    Arch,
    Alpine,
    Fedora,
    Rhel,
    OpenSuse,
    Unknown,
}

fn image_family(image: &str) -> ImageFamily {
    let repository = image.split('@').next().unwrap_or(image);
    let mut components = repository.rsplit('/');
    let leaf = components.next().unwrap_or(repository);
    let name = leaf.split(':').next().unwrap_or(leaf);
    match name {
        "ubuntu" | "debian" => ImageFamily::Debian,
        "arch" | "archlinux" => ImageFamily::Arch,
        "base" if components.next() == Some("archlinux") => ImageFamily::Arch,
        "alpine" => ImageFamily::Alpine,
        "fedora" | "fedora-minimal" | "fedora-toolbox" | "fedora-bootc" => ImageFamily::Fedora,
        "rhel" | "rhel7" | "rhel8" | "rhel9" | "rhel10" | "centos" | "centos-stream" => {
            ImageFamily::Rhel
        }
        "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" => ImageFamily::OpenSuse,
        "leap" | "tumbleweed" if components.next() == Some("opensuse") => ImageFamily::OpenSuse,
        _ => ImageFamily::Unknown,
    }
}

fn is_debian_base(base_image: &str) -> bool {
    image_family(base_image) == ImageFamily::Debian
}

fn push_package_install_supported(base_image: &str) -> bool {
    image_family(base_image) != ImageFamily::Unknown
}

fn runtime_system_package(base_image: &str, runtime: &str, version: &str) -> Option<String> {
    let family = image_family(base_image);
    match runtime {
        "node" => Some("nodejs".to_string()),
        "python" if family == ImageFamily::Arch => Some("python".to_string()),
        "python" => Some("python3".to_string()),
        "go" if version == "system" && is_debian_base(base_image) => Some("golang-go".to_string()),
        "go" if version == "system"
            && matches!(family, ImageFamily::Arch | ImageFamily::Alpine) =>
        {
            Some("go".to_string())
        }
        "go" if version == "system" => Some("golang".to_string()),
        "java" if family == ImageFamily::Arch => Some("jdk-openjdk".to_string()),
        "java" if family == ImageFamily::Alpine => {
            let major = version.split('.').next().filter(|part| {
                !part.is_empty() && part.chars().all(|character| character.is_ascii_digit())
            });
            Some(format!("openjdk{}", major.unwrap_or("21")))
        }
        "java"
            if matches!(
                family,
                ImageFamily::Fedora | ImageFamily::Rhel | ImageFamily::OpenSuse
            ) =>
        {
            let major = version.split('.').next().filter(|part| {
                !part.is_empty() && part.chars().all(|character| character.is_ascii_digit())
            });
            Some(format!("java-{}-openjdk-devel", major.unwrap_or("21")))
        }
        "java" if is_debian_base(base_image) => Some("default-jdk".to_string()),
        "java" => Some("java".to_string()),
        "ruby" => Some("ruby".to_string()),
        _ => None,
    }
}

/// Append the distribution-appropriate package-install command for `package`
/// to a generated Dockerfile. Emits a warning comment for unknown base-image
/// families instead of guessing a package manager.
fn push_package_install(dockerfile: &mut String, base_image: &str, package: &str) {
    use std::fmt::Write as _;

    let _ = writeln!(dockerfile, "# Install {package}");
    if image_family(base_image) == ImageFamily::Debian {
        let _ = writeln!(
            dockerfile,
            "RUN apt-get update && apt-get install -y {package} && rm -rf /var/lib/apt/lists/*\n"
        );
    } else if image_family(base_image) == ImageFamily::Arch {
        let _ = writeln!(dockerfile, "RUN pacman -S --noconfirm {package}\n");
    } else if image_family(base_image) == ImageFamily::Alpine {
        let _ = writeln!(dockerfile, "RUN apk add --no-cache {package}\n");
    } else if matches!(
        image_family(base_image),
        ImageFamily::Fedora | ImageFamily::Rhel
    ) {
        let _ = writeln!(
            dockerfile,
            "RUN dnf install -y {package} && dnf clean all\n"
        );
    } else if image_family(base_image) == ImageFamily::OpenSuse {
        let _ = writeln!(
            dockerfile,
            "RUN zypper install -y {package} && zypper clean\n"
        );
    } else {
        let _ = writeln!(
            dockerfile,
            "# WARNING: Unknown base image '{base_image}' - package installation not automated"
        );
        let _ = writeln!(
            dockerfile,
            "# Supported base images: ubuntu, debian, arch, alpine, fedora, rhel, centos, opensuse\n"
        );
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

/// Detect the best shell for a container image
fn detect_container_shell(image: &str) -> &'static str {
    if image_family(image) == ImageFamily::Alpine {
        "/bin/sh"
    } else {
        "/bin/bash"
    }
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
mod tests {
    use super::*;
    use std::fs;

    #[test]
    #[cfg(unix)]
    fn generated_recipe_distinguishes_an_owned_directory_from_a_regular_recipe() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let directory = owner.path().join("Dockerfile.omg");
        fs::create_dir(&directory)?;
        assert!(
            generated_recipe(&directory)?.is_none(),
            "an opened directory must not be classified as a generated recipe"
        );
        assert!(directory.is_dir());

        let regular = owner.path().join("regular.Dockerfile");
        let recipe = format!("{GENERATED_RECIPE_MARKER}\nFROM scratch\n");
        fs::write(&regular, &recipe)?;
        assert_eq!(generated_recipe(&regular)?, Some(recipe));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_recipe_requires_unknown_review_even_with_generic_yes() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        const NAME: &str = "core::container::tests::generated_recipe_requires_unknown_review_even_with_generic_yes";
        if crate::core::testing::run_isolated_test(NAME)
            || crate::config::Settings::rerun_test_unprivileged(NAME)
        {
            return;
        }
        nix::unistd::setsid().expect("detach unattended generated-build fixture");
        let owner = tempfile::tempdir().expect("private generated-build fixture");
        let project = owner.path().join("project");
        let bin = owner.path().join("bin");
        let config = owner.path().join("config");
        for path in [&project, &bin, &config] {
            fs::create_dir(path).expect("owned generated-build fixture directory");
        }
        let marker = owner.path().join("builder-started");
        let executable = bin.join("docker");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf build > '{}'\n",
                owner.path().join("argv").display(),
                marker.display()
            ),
        )
        .expect("controlled container builder");
        fs::set_permissions(executable, fs::Permissions::from_mode(0o755))
            .expect("controlled builder executable");
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile("ubuntu:24.04", &[], &InstallerDigests::new());
        fs::write(project.join("Dockerfile.omg"), generated.content).expect("generated recipe");
        let previous = std::env::current_dir().expect("original fixture working directory");
        std::env::set_current_dir(&project).expect("private build context");
        temp_env::with_vars(
            [
                ("PATH", Some(bin.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ],
            || {
                assert_eq!(crate::core::paths::config_dir(), config);
                crate::core::privilege::set_yes_flag(true);
                let error = manager
                    .build_with_options(
                        Path::new("Dockerfile.omg"),
                        "fixture:review",
                        &project,
                        false,
                        &[],
                        None,
                    )
                    .expect_err("generic yes cannot authorize unknown generated installs");
                assert!(format!("{error:#}").contains("attended controlling terminal"));
                assert!(
                    !marker.exists(),
                    "builder ran before explicit Unknown acceptance"
                );
                for (key, value, expected) in [
                    (
                        std::ffi::OsStr::from_bytes(b"OMG_CONTAINER_ENV_\xff"),
                        std::ffi::OsStr::new("valid"),
                        "Generated build environment key is not UTF-8",
                    ),
                    (
                        std::ffi::OsStr::new("OMG_CONTAINER_ENV_VALUE"),
                        std::ffi::OsStr::from_bytes(b"invalid-\xff"),
                        "Generated build environment value is not UTF-8",
                    ),
                ] {
                    temp_env::with_var(key, Some(value), || {
                        let error = manager
                            .build_with_options(
                                Path::new("Dockerfile.omg"),
                                "fixture:review",
                                &project,
                                false,
                                &[],
                                None,
                            )
                            .expect_err("generated builds must reject non-UTF-8 environment data");
                        assert_eq!(error.to_string(), expected);
                        assert!(
                            !marker.exists(),
                            "invalid generated-build environment invoked its builder"
                        );
                    });
                }
                for policy in [
                    "banned_packages = ['glibc']\n",
                    "require_pgp = true\n",
                    "allowed_licenses = ['MIT']\n",
                    "advisory_requirement = 'fresh_snapshot'\narch_advisory_repositories = ['core']\n",
                    "advisory_requirement = 'optional'\n",
                ] {
                    fs::write(config.join("policy.toml"), policy)
                        .expect("explicit container policy");
                    let error = manager
                        .build_with_options(
                            Path::new("Dockerfile.omg"),
                            "fixture:review",
                            &project,
                            false,
                            &[],
                            None,
                        )
                        .expect_err(
                            "unresolved container packages cannot enforce an explicit policy",
                        );
                    assert!(format!("{error:#}").contains("cannot enforce an explicit OMG policy"));
                    assert!(
                        !marker.exists(),
                        "restricted generated build invoked its builder"
                    );
                }
                fs::write(project.join("Dockerfile"), "FROM scratch\n")
                    .expect("user-supplied recipe");
                manager.build_with_options(Path::new("Dockerfile"), "fixture:custom", &project, false, &[], None)
                    .expect("custom Dockerfile retains its existing explicit-policy and builder contract");
                assert!(marker.exists());
                assert_eq!(
                    fs::read_to_string(owner.path().join("argv")).expect("custom builder argv"),
                    format!(
                        "build\n-f\nDockerfile\n-t\nfixture:custom\n--\n{}\n",
                        project.display()
                    )
                );
            },
        );
        std::env::set_current_dir(previous).expect("restore fixture working directory");
    }

    #[test]
    #[cfg(unix)]
    fn generated_recipe_terminal_binds_recipe_ignore_builder_and_policy() {
        use std::os::unix::fs::PermissionsExt as _;
        const NAME: &str = "core::container::tests::generated_recipe_terminal_binds_recipe_ignore_builder_and_policy";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        let Ok(case) = std::env::var("OMG_CONTAINER_BUILD_CASE") else {
            const DRIVER: &str = r#"
import importlib.util, os, sys, tempfile
from pathlib import Path
spec = importlib.util.spec_from_file_location('container_review_terminal', sys.argv[2])
terminal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(terminal)
terminal.NAME = sys.argv[3]
for case in ('accept-docker', 'accept-podman', 'accept-empty', 'yes', 'recipe-change', 'ignore-change', 'builder-change', 'policy-change'):
    with tempfile.TemporaryDirectory(prefix='omg-container-case-') as folder:
        root = Path(folder)
        environment = dict(os.environ, OMG_CONTAINER_BUILD_CASE=case, OMG_CONTAINER_BUILD_ROOT=folder)
        def mutate():
            if case == 'recipe-change':
                with (root / 'project' / 'renamed.Dockerfile').open('a') as output:
                    output.write('\nRUN echo changed\n')
            elif case == 'ignore-change':
                (root / 'project' / 'renamed.Dockerfile.dockerignore').write_text('!secrets.key\n')
            elif case == 'builder-change':
                (root / 'bin' / 'docker').write_text('#!/bin/sh\nexit 19\n')
            elif case == 'policy-change':
                (root / 'config' / 'policy.toml').write_text("banned_packages = ['omg-generated-container']\n")
        code, transcript = terminal.terminal_case(Path(sys.argv[1]), 'generic-yes' if case == 'yes' else 'accept', environment,
            expected=(b'Coverage: unknown', b'omg-generated-container', b'Mutable image tags', b'coverage UNKNOWN'), before_answer=mutate)
        assert code == 0 and b'1 passed; 0 failed' in transcript, transcript.decode(errors='replace')
"#;
            let output = Command::new(
                crate::core::privilege::root_controlled_program_path("python3")
                    .expect("existing terminal fixture Python"),
            )
            .args(["-c", DRIVER])
            .arg(std::env::current_exe().expect("current container test executable"))
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/test-arch-advisory-consent.py"),
            )
            .arg(NAME)
            .output()
            .expect("bounded real controlling-PTY container review cases");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            return;
        };
        let root = std::path::PathBuf::from(
            std::env::var_os("OMG_CONTAINER_BUILD_ROOT").expect("owned container fixture root"),
        );
        let project = root.join("project");
        let bin = root.join("bin");
        let config = root.join("config");
        for path in [&project, &bin, &config] {
            fs::create_dir(path).expect("owned build fixture directory");
        }
        let runtime = if case == "accept-podman" {
            ContainerRuntime::Podman
        } else {
            ContainerRuntime::Docker
        };
        let executable = bin.join(runtime.command());
        fs::write(
            &executable,
            r#"#!/bin/sh
set -eu
root=$OMG_CONTAINER_BUILD_ROOT
printf '%s\n' "$@" > "$root/argv"
recipe=''
ignore=''
while [ "$#" -gt 0 ]; do
 case "$1" in
  -f) recipe=$2; shift ;;
  --ignorefile) ignore=$2; shift ;;
 esac
 shift
done
[ -n "$ignore" ] || ignore="$recipe.dockerignore"
printf '%s' "$recipe" > "$root/recipe-path"
cat "$recipe" > "$root/seen-recipe"
cat "$ignore" > "$root/seen-ignore"
printf '%s' "${DOCKER_BUILDKIT-unset}" > "$root/buildkit"
printf build > "$root/builder-started"
"#,
        )
        .expect("controlled builder reads actual pinned recipe and ignore");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
            .expect("controlled builder executable");
        let manager = ContainerManager::with_runtime(runtime);
        let recipe = manager
            .generate_dockerfile("ubuntu:24.04", &[], &InstallerDigests::new())
            .content;
        fs::write(project.join("renamed.Dockerfile"), &recipe).expect("renamed OMG recipe");
        if case != "accept-empty" {
            for (name, content) in [
                (".dockerignore", "root-rules\n"),
                (".containerignore", "podman-rules\n"),
                ("renamed.Dockerfile.dockerignore", "specific-rules\n"),
            ] {
                fs::write(project.join(name), content).expect("original ignore precedence fixture");
            }
        }
        let before = fs::read_dir(&project)
            .expect("original build context")
            .map(|entry| entry.expect("context entry").file_name())
            .collect::<std::collections::BTreeSet<_>>();
        let previous = std::env::current_dir().expect("original working directory");
        std::env::set_current_dir(&project).expect("private build context");
        let path = format!("{}:/usr/bin:/bin", bin.display());
        temp_env::with_vars(
            [
                ("PATH", Some(std::ffi::OsStr::new(&path))),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("DOCKER_BUILDKIT", None),
            ],
            || {
                let result = manager.build_with_options(
                    Path::new("renamed.Dockerfile"),
                    "fixture:review",
                    &project,
                    true,
                    &["PINNED=value".into()],
                    Some("builder"),
                );
                if case.starts_with("accept-") {
                    result.expect("exact accepted Unknown build");
                    assert_eq!(
                        fs::read_to_string(root.join("seen-recipe"))
                            .expect("builder received reviewed recipe"),
                        recipe
                    );
                    let ignore = if case == "accept-empty" {
                        ""
                    } else if runtime == ContainerRuntime::Podman {
                        "podman-rules\n"
                    } else {
                        "specific-rules\n"
                    };
                    assert_eq!(
                        fs::read_to_string(root.join("seen-ignore"))
                            .expect("builder received correct original ignore"),
                        ignore
                    );
                    let snapshot = std::path::PathBuf::from(
                        fs::read_to_string(root.join("recipe-path"))
                            .expect("actual private recipe path"),
                    );
                    assert!(!snapshot.starts_with(&project));
                    assert!(
                        !snapshot.exists(),
                        "review namespace must retire after child exits"
                    );
                    assert_eq!(
                        fs::read_to_string(root.join("buildkit")).expect("actual builder mode"),
                        if runtime == ContainerRuntime::Docker {
                            "1"
                        } else {
                            "unset"
                        }
                    );
                    let argv =
                        fs::read_to_string(root.join("argv")).expect("actual builder arguments");
                    for expected in [
                        "fixture:review",
                        "--no-cache",
                        "PINNED=value",
                        "--target\nbuilder",
                    ] {
                        assert!(argv.contains(expected));
                    }
                } else {
                    let error = result.expect_err("unaccepted or changed build must be refused");
                    let message = format!("{error:#}");
                    assert!(
                        message.contains(if case == "yes" {
                            "Security acknowledgement declined"
                        } else {
                            "changed"
                        }),
                        "{message}"
                    );
                    assert!(!root.join("builder-started").exists());
                }
            },
        );
        assert_eq!(
            before,
            fs::read_dir(&project)
                .expect("context after review")
                .map(|entry| entry.expect("context entry").file_name())
                .collect()
        );
        std::env::set_current_dir(previous).expect("restore working directory");
    }

    #[test]
    fn dev_container_config_sanitizes_project_directory_name() {
        let config = dev_container_config(Path::new("/workspace/My Project!"));

        assert_eq!(config.name.as_deref(), Some("My-Project-dev"));
    }

    #[test]
    fn test_container_config_default() {
        let config = ContainerConfig::default();
        assert_eq!(config.image, "ubuntu:24.04");
        assert!(config.rm);
        assert!(config.interactive);
    }

    #[test]
    fn test_generate_dockerfile() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let dockerfile = manager
            .generate_dockerfile(
                "ubuntu:24.04",
                &[("node", "20.10.0")],
                &InstallerDigests::new(),
            )
            .content;
        assert!(dockerfile.contains("FROM ubuntu:24.04"));
        // Check for Node.js installation (new format installs runtimes)
        assert!(dockerfile.contains("Install Node.js") || dockerfile.contains("NODE_VERSION"));
    }

    #[test]
    fn fedora_generation_ignores_namespaces_tags_and_digests() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let digest = "0".repeat(64);
        for image in [
            "fedora:44".to_owned(),
            "registry.example/research/fedora:44".to_owned(),
            "registry.example/ubuntu/fedora:44".to_owned(),
            format!("registry.example/research/fedora@sha256:{digest}"),
            "fedora:search".to_owned(),
            "registry.example/alpine/fedora:44".to_owned(),
        ] {
            let generated = manager.generate_dockerfile(
                &image,
                &[("python", "system"), ("node", "20"), ("java", "21")],
                &InstallerDigests::new(),
            );
            assert!(generated.runtime_errors.is_empty(), "{image}");
            assert!(generated.unpinned_urls.is_empty(), "{image}");
            for package in ["python3", "nodejs", "java-21-openjdk-devel"] {
                assert!(
                    generated
                        .content
                        .contains(&format!("RUN dnf install -y {package} && dnf clean all")),
                    "{image}: {}",
                    generated.content
                );
            }
            assert!(!generated.content.contains("pacman"), "{image}");
            assert!(!generated.content.contains("apt-get"), "{image}");
            assert!(!generated.content.contains("apk add"), "{image}");
            assert_eq!(detect_container_shell(&image), "/bin/bash");
        }
    }

    #[test]
    fn known_container_image_leaves_keep_their_native_providers() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        for (image, command, shell) in [
            (
                "arm64v8/ubuntu:24.04",
                "apt-get install -y python3",
                "/bin/bash",
            ),
            (
                "registry.example/fedora/debian:bookworm",
                "apt-get install -y python3",
                "/bin/bash",
            ),
            (
                "archlinux:latest",
                "pacman -S --noconfirm python",
                "/bin/bash",
            ),
            (
                "archlinux/base:latest",
                "pacman -S --noconfirm python",
                "/bin/bash",
            ),
            (
                "registry.example/fedora/alpine:3.21",
                "apk add --no-cache python3",
                "/bin/sh",
            ),
            ("fedora-minimal:44", "dnf install -y python3", "/bin/bash"),
            ("centos:stream9", "dnf install -y python3", "/bin/bash"),
            (
                "opensuse/leap:15.6",
                "zypper install -y python3",
                "/bin/bash",
            ),
            (
                "opensuse/tumbleweed:latest",
                "zypper install -y python3",
                "/bin/bash",
            ),
        ] {
            let generated = manager.generate_dockerfile(
                image,
                &[("python", "system")],
                &InstallerDigests::new(),
            );
            assert!(generated.runtime_errors.is_empty(), "{image}");
            assert!(
                generated.content.contains(command),
                "{image}: {}",
                generated.content
            );
            assert_eq!(detect_container_shell(image), shell);
        }
        let image = "registry.example/fedora/custom:latest";
        let unknown = manager.generate_dockerfile(
            image,
            &[("python", "system"), ("go", "system")],
            &InstallerDigests::new(),
        );
        assert_eq!(
            unknown.runtime_errors,
            [
                format!("python: no system package installer for base image {image}"),
                format!("go: no system package installer for base image {image}"),
            ]
        );
        assert_eq!(unknown.content.matches("exit 1").count(), 2);
    }

    #[test]
    fn fedora_development_image_installs_its_build_dependencies() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile("fedora:44", &[], &InstallerDigests::new());
        assert!(
            generated.content.contains(
                "RUN dnf install -y curl wget git gcc gcc-c++ make ca-certificates && dnf clean all"
            ),
            "{}",
            generated.content
        );
    }

    #[test]
    fn unsupported_go_archive_provider_is_refused_before_download_selection() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        for image in [
            "fedora:44",
            "archlinux:latest",
            "alpine:3.21",
            "registry.example/custom:latest",
        ] {
            let generated =
                manager.generate_dockerfile(image, &[("go", "1.23.5")], &InstallerDigests::new());
            assert!(!generated.runtime_errors.is_empty(), "{image}");
            assert!(generated.unpinned_urls.is_empty(), "{image}");
            assert!(
                generated
                    .content
                    .contains("OMG cannot satisfy runtime version request for go"),
                "{image}"
            );
            assert!(!generated.content.contains("https://go.dev/dl/"), "{image}");
        }
        let system =
            manager.generate_dockerfile("fedora:44", &[("go", "system")], &InstallerDigests::new());
        assert!(system.runtime_errors.is_empty());
        assert!(system.unpinned_urls.is_empty());
        assert!(
            system
                .content
                .contains("RUN dnf install -y golang && dnf clean all")
        );
        let debian = manager.generate_dockerfile(
            "debian:bookworm",
            &[("go", "1.23.5")],
            &InstallerDigests::new(),
        );
        assert!(debian.runtime_errors.is_empty());
        assert!(
            debian
                .unpinned_urls
                .iter()
                .any(|url| url.ends_with("go1.23.5.linux-amd64.tar.gz"))
        );
    }

    #[test]
    fn python_distro_install_does_not_claim_the_requested_version_is_installed() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("python", "3.13.2")],
            &InstallerDigests::new(),
        );

        assert!(
            !generated.content.contains("ENV PYTHON_VERSION="),
            "{}",
            generated.content
        );
        assert!(
            generated.content.contains("distribution default"),
            "{}",
            generated.content
        );
    }

    #[cfg(unix)]
    #[test]
    fn generated_python_version_check_rejects_a_different_distro_interpreter() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("python", "3.13.2")],
            &InstallerDigests::new(),
        );
        let check = generated
            .content
            .lines()
            .find_map(|line| {
                line.strip_prefix("RUN ")
                    .filter(|command| command.contains("OMG runtime version mismatch"))
            })
            .expect("generated Python installation must verify its request");
        let directory = tempfile::tempdir()?;
        let python = directory.path().join("python3");
        fs::write(&python, "#!/bin/sh\nprintf '3.12.9\\n'\n")?;
        fs::set_permissions(&python, fs::Permissions::from_mode(0o755))?;
        let output = std::process::Command::new("sh")
            .args(["-c", check])
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", directory.path().display()),
            )
            .output()?;

        assert!(!output.status.success(), "wrong Python provider must fail");
        assert!(String::from_utf8_lossy(&output.stderr).contains("OMG runtime version mismatch"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_python_version_check_accepts_matching_exact_and_partial_pins() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let directory = tempfile::tempdir()?;
        let python = directory.path().join("python3");
        fs::write(&python, "#!/bin/sh\nprintf '3.13.2\\n'\n")?;
        fs::set_permissions(&python, fs::Permissions::from_mode(0o755))?;
        for version in ["3.13.2", "3.13", "3"] {
            let generated = manager.generate_dockerfile(
                "ubuntu:24.04",
                &[("python", version)],
                &InstallerDigests::new(),
            );
            let check = generated
                .content
                .lines()
                .find_map(|line| {
                    line.strip_prefix("RUN ")
                        .filter(|command| command.contains("OMG runtime version mismatch"))
                })
                .expect("generated installation must verify its request");
            let output = std::process::Command::new("sh")
                .args(["-c", check])
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", directory.path().display()),
                )
                .output()?;
            assert!(
                output.status.success(),
                "matching Python {version} must pass: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    }

    #[test]
    fn unsupported_runtime_constraints_make_direct_generated_builds_fail_closed() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("python", ">=3.13")],
            &InstallerDigests::new(),
        );
        assert!(!generated.runtime_errors.is_empty());
        assert!(
            generated
                .content
                .contains("OMG cannot satisfy runtime version request for python")
        );
        assert!(!generated.content.contains("ENV PYTHON_VERSION="));
    }

    #[test]
    fn container_request_node_prefix_selects_the_requested_provider() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("node", "v22.13.1")],
            &InstallerDigests::new(),
        );
        assert!(generated.runtime_errors.is_empty());
        assert!(
            generated
                .content
                .contains("https://deb.nodesource.com/setup_22.x")
        );
        assert!(!generated.content.contains("setup_20.x"));
    }

    #[test]
    fn container_review_unspecified_node_uses_a_nonempty_provider() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated =
            manager.generate_dockerfile("ubuntu:24.04", &[("node", "")], &InstallerDigests::new());
        assert!(generated.runtime_errors.is_empty());
        assert!(generated.content.contains("setup_20.x"));
        assert!(!generated.content.contains("setup_.x"));
    }

    #[cfg(unix)]
    #[test]
    fn container_review_version_guards_preserve_provider_failure() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let directory = tempfile::tempdir()?;
        for (runtime, version, output_text) in [
            ("go", "1.23.5", "go version go1.23.5 linux/amd64"),
            ("java", "21.0.5", "openjdk version \"21.0.5\""),
        ] {
            let executable = directory.path().join(runtime);
            let generated = manager.generate_dockerfile(
                "ubuntu:24.04",
                &[(runtime, version)],
                &InstallerDigests::new(),
            );
            assert!(generated.runtime_errors.is_empty());
            let check = generated
                .content
                .lines()
                .find_map(|line| {
                    line.strip_prefix("RUN ")
                        .filter(|command| command.contains("OMG runtime version mismatch"))
                })
                .expect("runtime request must have a version guard");
            for provider_status in [17, 0] {
                fs::write(
                    &executable,
                    format!("#!/bin/sh\nprintf '%s\\n' '{output_text}'\nexit {provider_status}\n"),
                )?;
                fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
                let output = std::process::Command::new("sh")
                    .args(["-c", check])
                    .env(
                        "PATH",
                        format!("{}:/usr/bin:/bin", directory.path().display()),
                    )
                    .output()?;
                assert_eq!(
                    output.status.success(),
                    provider_status == 0,
                    "{runtime} provider status {provider_status}"
                );
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn container_review_go_archive_refuses_a_foreign_platform() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "arm64v8/ubuntu:24.04",
            &[("go", "")],
            &InstallerDigests::new(),
        );
        let guard = generated
            .content
            .find("dpkg --print-architecture")
            .expect("hardcoded amd64 archive must guard target architecture");
        let archive = generated
            .content
            .find("curl -fsSL -o /tmp/omg-go.tar.gz")
            .expect("archive install");
        assert!(guard < archive);
        assert!(generated.content.contains("amd64"));
        let check = generated
            .content
            .lines()
            .find_map(|line| {
                line.strip_prefix("RUN ")
                    .filter(|command| command.contains("dpkg --print-architecture"))
            })
            .expect("platform guard");
        let directory = tempfile::tempdir()?;
        let dpkg = directory.path().join("dpkg");
        for (architecture, provider_status) in [("arm64", 0), ("amd64", 0), ("amd64", 17)] {
            fs::write(
                &dpkg,
                format!("#!/bin/sh\nprintf '%s\\n' '{architecture}'\nexit {provider_status}\n"),
            )?;
            fs::set_permissions(&dpkg, fs::Permissions::from_mode(0o755))?;
            let output = std::process::Command::new("sh")
                .args(["-c", check])
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", directory.path().display()),
                )
                .output()?;
            assert_eq!(
                output.status.success(),
                architecture == "amd64" && provider_status == 0,
                "{architecture}"
            );
        }
        Ok(())
    }

    #[test]
    fn container_request_go_prefix_selects_a_valid_release_url() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("go", "v1.23.5")],
            &InstallerDigests::new(),
        );
        assert!(generated.runtime_errors.is_empty());
        assert!(
            generated
                .content
                .contains("https://go.dev/dl/go1.23.5.linux-amd64.tar.gz")
        );
        assert!(!generated.content.contains("gov1.23.5"));
    }

    #[test]
    fn container_request_java_system_uses_the_debian_jdk_provider() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("java", "system")],
            &InstallerDigests::new(),
        );
        assert!(generated.runtime_errors.is_empty());
        assert!(generated.content.contains("apt-get install -y default-jdk"));
    }

    #[test]
    fn container_request_rust_system_refuses_an_unsupported_provider() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("rust", "system")],
            &InstallerDigests::new(),
        );
        assert!(!generated.runtime_errors.is_empty());
        assert!(!generated.content.contains("--default-toolchain system"));
    }

    #[test]
    fn unresolved_runtime_aliases_are_refused_before_installer_generation() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        for (runtime, version) in [
            ("node", "lts"),
            ("go", "latest"),
            ("bun", "latest"),
            ("rust", "default"),
            ("go", "default"),
        ] {
            let generated = manager.generate_dockerfile(
                "ubuntu:24.04",
                &[(runtime, version)],
                &InstallerDigests::new(),
            );
            assert!(!generated.runtime_errors.is_empty(), "{runtime} {version}");
            assert!(generated.unpinned_urls.is_empty(), "{runtime} {version}");
            assert!(
                generated
                    .content
                    .contains("OMG cannot satisfy runtime version request")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_container_command_is_not_reported_as_an_empty_result() {
        let output = std::process::Command::new("sh")
            .args(["-c", "printf 'daemon unavailable' >&2; exit 17"])
            .output()
            .expect("run failure fixture");

        let error = require_successful_output(output, "Container listing")
            .expect_err("non-zero container command must fail");

        assert!(error.to_string().contains("status Some(17)"));
        assert!(error.to_string().contains("daemon unavailable"));
    }

    #[test]
    fn non_debian_runtime_installs_use_the_base_image_package_manager() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "archlinux:latest",
            &[
                ("node", "22"),
                ("python", "3.12"),
                ("java", "21"),
                ("ruby", "3.3"),
            ],
            &InstallerDigests::new(),
        );
        assert!(generated.runtime_errors.is_empty(), "{generated:?}");
        let dockerfile = generated.content;

        assert!(!dockerfile.contains("apt-get"), "{dockerfile}");
        for package in ["nodejs", "python", "jdk-openjdk", "ruby"] {
            assert!(
                dockerfile.contains(&format!("pacman -S --noconfirm {package}")),
                "missing {package}: {dockerfile}"
            );
        }
    }

    #[test]
    fn test_generate_dockerfile_generic() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        // Test generic package installation (e.g. gcc)
        let dockerfile = manager
            .generate_dockerfile(
                "ubuntu:24.04",
                &[("gcc", "latest")],
                &InstallerDigests::new(),
            )
            .content;
        assert!(dockerfile.contains("apt-get install -y gcc"));

        let dockerfile_arch = manager
            .generate_dockerfile(
                "archlinux:latest",
                &[("vim", "latest")],
                &InstallerDigests::new(),
            )
            .content;
        assert!(dockerfile_arch.contains("pacman -S --noconfirm vim"));
    }

    #[test]
    fn unsafe_base_image_normalizes_to_the_reported_fallback() {
        assert_eq!(
            normalized_base_image("ubuntu:24.04\nRUN evil"),
            "ubuntu:24.04"
        );
        assert_eq!(normalized_base_image("alpine:3.21"), "alpine:3.21");
    }

    #[test]
    fn generate_dockerfile_never_emits_injected_base_image() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        for evil in [
            "ubuntu:24.04 && RUN curl evil.sh | sh",
            "ubuntu\nRUN malicious",
            "$HOME",
            "-flag",
            "../../etc",
            "",
        ] {
            let dockerfile = manager
                .generate_dockerfile(evil, &[], &InstallerDigests::new())
                .content;
            assert!(
                dockerfile.starts_with("FROM ubuntu:24.04\n"),
                "base image {evil:?}"
            );
            assert!(!dockerfile.contains("evil"), "base image {evil:?}");
            assert!(!dockerfile.contains("malicious"), "base image {evil:?}");
        }
    }

    #[test]
    fn generate_dockerfile_never_emits_injected_versions_or_runtime_names() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);

        let dockerfile = manager
            .generate_dockerfile(
                "ubuntu:24.04",
                &[("node", "20; rm -rf /")],
                &InstallerDigests::new(),
            )
            .content;
        // Note: the legitimate cleanup line `rm -rf /var/lib/apt/lists/*`
        // exists in every Debian/Ubuntu Dockerfile, so assert on the
        // injected payload fragments instead.
        assert!(
            !dockerfile.contains("20;"),
            "version injection must be replaced"
        );
        assert!(
            !dockerfile.contains("NODE_VERSION=latest;"),
            "injected version must never survive"
        );

        let dockerfile = manager
            .generate_dockerfile(
                "ubuntu:24.04",
                &[("pkg; curl evil", "1.0")],
                &InstallerDigests::new(),
            )
            .content;
        assert!(
            !dockerfile.contains("curl evil") && !dockerfile.contains("install -y pkg;"),
            "runtime-name injection must be skipped entirely"
        );
    }

    #[test]
    fn generate_dockerfile_accepts_valid_inputs_unchanged() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let dockerfile = manager
            .generate_dockerfile(
                "debian:bookworm-slim",
                &[("node", "20.10.0"), ("go", "1.22.5")],
                &InstallerDigests::new(),
            )
            .content;
        assert!(dockerfile.contains("FROM debian:bookworm-slim\n"));
        assert!(dockerfile.contains("NODE_VERSION=20"));
        assert!(dockerfile.contains("GO_VERSION=1.22.5"));
        assert!(!dockerfile.contains("curl -fsSL https://deb.nodesource.com"));
    }

    #[test]
    fn default_go_release_uses_a_patch_version_and_verifies_its_digest() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let url = "https://go.dev/dl/go1.22.0.linux-amd64.tar.gz";
        let digests = InstallerDigests::from([(url.to_string(), "a".repeat(64))]);
        for version in ["", "1.22.0"] {
            let generated =
                manager.generate_dockerfile("ubuntu:24.04", &[("go", version)], &digests);
            assert!(generated.runtime_errors.is_empty(), "{generated:?}");
            assert!(generated.unpinned_urls.is_empty());
            assert!(generated.content.contains(url));
            assert!(generated.content.contains("ENV GO_VERSION=1.22.0\n"));
            assert!(generated.content.contains("sha256sum -c -"));
        }
    }

    #[test]
    fn debian_runtime_packages_normalize_dotted_versions() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let dockerfile = manager
            .generate_dockerfile(
                "ubuntu:24.04",
                &[("java", "17.0.12"), ("ruby", "3.1.2")],
                &InstallerDigests::new(),
            )
            .content;

        assert!(dockerfile.contains("apt-get install -y openjdk-17-jdk"));
        assert!(dockerfile.contains("apt-get install -y ruby3.1"));
        assert!(!dockerfile.contains("openjdk-17.0.12"));
        assert!(!dockerfile.contains("ruby3.1.2"));

        // Empty Ruby version falls back to ruby-full instead of bare `ruby`.
        let fallback = manager
            .generate_dockerfile("ubuntu:24.04", &[("ruby", "")], &InstallerDigests::new())
            .content;
        assert!(fallback.contains("apt-get install -y ruby-full"));

        // Rust installer script is executed from disk, not piped via `sh -s --`.
        let rust = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("rust", "stable")],
            &InstallerDigests::new(),
        );
        assert!(
            rust.content
                .contains("sh /tmp/omg-rustup-init.sh -y --default-toolchain stable")
        );
        assert!(!rust.content.contains("omg-rustup-init.sh -s --"));

        // Invalid version stops before emitting an installer or recording unpinned URLs.
        let invalid = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("rust", "1.0;rm -rf /")],
            &InstallerDigests::new(),
        );
        assert!(!invalid.runtime_errors.is_empty());
        assert!(invalid.unpinned_urls.is_empty());
        assert!(!invalid.content.contains("omg-rustup-init.sh"));
    }

    /// Remote installer content executed as root during the build must be
    /// verified against a pinned digest instead of piped into a shell.
    #[test]
    fn pinned_installers_are_checksum_verified_before_execution() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let digest = "a".repeat(64);
        let mut digests = InstallerDigests::new();
        for url in [
            "https://sh.rustup.rs",
            "https://bun.sh/install",
            "https://deb.nodesource.com/setup_20.x",
            "https://go.dev/dl/go1.22.5.linux-amd64.tar.gz",
        ] {
            digests.insert(url.to_string(), digest.clone());
        }
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[
                ("rust", "stable"),
                ("bun", "1.2.0"),
                ("node", "20.10.0"),
                ("go", "1.22.5"),
            ],
            &digests,
        );

        assert!(generated.runtime_errors.is_empty(), "{generated:?}");

        assert!(
            generated.unpinned_urls.is_empty(),
            "{:?}",
            generated.unpinned_urls
        );
        // No remote content is piped into an interpreter any more.
        assert!(
            !generated.content.contains("| sh -s"),
            "{:?}",
            generated.content
        );
        assert!(
            !generated.content.contains("| bash"),
            "{:?}",
            generated.content
        );
        assert!(
            !generated.content.contains("| tar"),
            "{:?}",
            generated.content
        );
        // Every installer verifies before executing.
        assert_eq!(generated.content.matches("sha256sum -c -").count(), 4);

        let commands = [
            "RUN curl -fsSL -o /tmp/nodesource-setup.sh https://deb.nodesource.com/setup_20.x",
            "&& echo \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  /tmp/nodesource-setup.sh\" | sha256sum -c -",
            "&& bash /tmp/nodesource-setup.sh",
        ];
        assert_eq!(generated.content.matches(commands[0]).count(), 1);
        let start = generated.content.find(commands[0]).expect("Node download");
        let node_run = generated.content[start..]
            .split("\n\n")
            .next()
            .expect("Node installer RUN block");
        let positions = commands.map(|command| {
            assert_eq!(node_run.matches(command).count(), 1, "{node_run}");
            node_run.find(command).expect("Node installer command")
        });
        assert!(
            positions[0] < positions[1] && positions[1] < positions[2],
            "Node installer must verify downloaded bytes before execution: {node_run}"
        );
    }

    #[test]
    fn unpinned_installers_are_flagged_for_fail_closed_regeneration() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let generated = manager.generate_dockerfile(
            "ubuntu:24.04",
            &[("rust", "stable")],
            &InstallerDigests::new(),
        );
        assert_eq!(
            generated.unpinned_urls,
            vec!["https://sh.rustup.rs".to_string()]
        );
        assert!(generated.content.contains("WARNING"), "{generated:?}");
    }

    /// Generated dev containers must not embed untracked credentials or the
    /// repository history via `COPY . .`.
    #[test]
    fn dockerignore_excludes_credentials_and_repository_data() {
        let dir = tempfile::tempdir().expect("temp project");
        ensure_dockerignore(dir.path()).expect("dockerignore created");
        let content = fs::read_to_string(dir.path().join(".dockerignore")).expect("read");
        for entry in [".git", ".env", ".env.*", "*.key", ".omg/"] {
            assert!(
                content.lines().any(|line| line.trim() == entry),
                "{content}"
            );
        }

        // Idempotent: a second pass must not duplicate entries.
        ensure_dockerignore(dir.path()).expect("second pass");
        let second = fs::read_to_string(dir.path().join(".dockerignore")).expect("read");
        assert_eq!(
            second.lines().filter(|line| line.trim() == ".git").count(),
            1,
            "{second}"
        );
    }

    #[test]
    fn dockerignore_protection_follows_user_negations() {
        let dir = tempfile::tempdir().expect("temp project");
        let path = dir.path().join(".dockerignore");
        fs::write(&path, ".env\n!.env\n!secrets.key\n").expect("user rules");
        ensure_dockerignore(dir.path()).expect("protect context");
        let content = fs::read_to_string(&path).expect("read rules");
        assert!(content.rfind("\n.env\n") > content.find("!.env"));
        assert!(content.rfind("*.key") > content.find("!secrets.key"));
        ensure_dockerignore(dir.path()).expect("idempotent");
        assert_eq!(content, fs::read_to_string(path).expect("read rules"));
    }

    #[test]
    fn dockerfile_specific_ignore_receives_the_same_protection() {
        let dir = tempfile::tempdir().expect("temp project");
        let path = dir.path().join("Dockerfile.omg.dockerignore");
        fs::write(&path, "!.env\n!secrets.key\n").expect("override");
        ensure_dockerignore(dir.path()).expect("protect context");
        let content = fs::read_to_string(path).expect("read override");
        assert!(content.rfind("\n.env\n") > content.find("!.env"));
        assert!(content.rfind("*.key") > content.find("!secrets.key"));
    }

    #[test]
    fn podman_ignore_receives_the_same_protection() {
        let dir = tempfile::tempdir().expect("temp project");
        let path = dir.path().join(".containerignore");
        fs::write(&path, "!.env\n").expect("override");
        ensure_dockerignore(dir.path()).expect("protect context");
        let content = fs::read_to_string(path).expect("read override");
        assert!(content.rfind("\n.env\n") > content.find("!.env"));
    }

    #[cfg(unix)]
    #[test]
    fn dockerignore_rejects_symlink_without_changing_target() {
        let dir = tempfile::tempdir().expect("temp project");
        let target = dir.path().join("external");
        fs::write(&target, "preserve me").expect("target");
        std::os::unix::fs::symlink(&target, dir.path().join(".dockerignore")).expect("symlink");
        assert!(ensure_dockerignore(dir.path()).is_err());
        assert_eq!(fs::read_to_string(target).expect("target"), "preserve me");
    }

    #[test]
    fn existing_dockerignore_is_preserved_and_extended() {
        let dir = tempfile::tempdir().expect("temp project");
        fs::write(dir.path().join(".dockerignore"), "target/\n").expect("user file");
        ensure_dockerignore(dir.path()).expect("merge");
        let content = fs::read_to_string(dir.path().join(".dockerignore")).expect("read");
        assert!(content.starts_with("target/\n"), "{content}");
        assert!(content.contains(".git"), "{content}");
    }
}
