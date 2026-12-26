//! Container CLI commands

use anyhow::{Context, Result};
use std::io::Write as _;

use crate::cli::components::Components;
use crate::cli::tea::Cmd;

use crate::core::container::{
    ContainerConfig, ContainerManager, ContainerRuntime, InstallerDigests, detect_runtime,
    dev_container_config, ensure_dockerignore, normalized_base_image,
};

/// Parse environment variables from strict `KEY=VALUE` entries.
///
/// Malformed entries are rejected instead of being silently dropped.
fn parse_env_vars(env: &[String]) -> Result<Vec<(String, String)>> {
    env.iter()
        .map(|e| {
            let (key, value) = e.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("Invalid environment variable '{e}': expected KEY=VALUE")
            })?;
            if key.is_empty() {
                anyhow::bail!("Invalid environment variable: empty KEY");
            }
            Ok((key.to_string(), value.to_string()))
        })
        .collect()
}

/// Parse volume mounts from `host:container` entries.
///
/// Suffix modes such as `host:container:ro` are NOT supported and are
/// rejected explicitly instead of being silently truncated to read-write.
fn parse_volumes(volumes: &[String]) -> Result<Vec<(String, String)>> {
    volumes
        .iter()
        .map(|v| {
            let mut parts = v.split(':');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(host), Some(container), None)
                    if !host.is_empty() && !container.is_empty() =>
                {
                    Ok((host.to_string(), container.to_string()))
                }
                (_, _, Some(mode)) => Err(anyhow::anyhow!(
                    "Volume mount options ('{mode}') are not supported in '{v}'"
                )),
                _ => Err(anyhow::anyhow!(
                    "Invalid volume mount '{v}': expected HOST:CONTAINER"
                )),
            }
        })
        .collect()
}

/// Validate a container image reference or user-provided container name
/// through the shared security allowlists. One allowlist everywhere: image
/// refs use the image grammar, container names use the package-name grammar.
fn validate_container_ref(kind: &str, value: &str) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let valid = match kind {
        "image" => crate::core::security::validate_image_ref(value).is_ok(),
        _ => crate::core::security::validate_package_name(value).is_ok(),
    };
    if !valid {
        return execute_cmd(crate::cli::components::Components::error_with_suggestion(
            format!("Invalid {kind} name"),
            "Names must match the expected character allowlist",
        ));
    }
    Ok(())
}

/// Resolve the SHA-256 digest for one installer URL.
///
/// Scripts are fetched over the shared bounded TLS client and hashed; the
/// Go tarball digest is looked up in go.dev's published release metadata
/// instead of downloading the (hundreds-of-MB) artifact.
async fn resolve_installer_digest(url: &str) -> Result<String> {
    use crate::core::http::BoundedResponseExt;
    use sha2::Digest as _;

    let response = installer_digest_request(url)
        .send()
        .await
        .with_context(|| format!("Failed to fetch {url} for digest pinning"))?;
    anyhow::ensure!(
        response.status().is_success(),
        "Failed to fetch {url} for digest pinning: HTTP {}",
        response.status()
    );
    if url.starts_with("https://go.dev/dl/") {
        let metadata: serde_json::Value = response.bounded_json().await?;
        return go_tarball_digest(&metadata, url)
            .with_context(|| format!("go.dev does not publish a digest for {url}"));
    }
    let body = response.bounded_text().await?;
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in sha2::Sha256::digest(body.as_bytes()) {
        let _ = write!(digest, "{byte:02x}");
    }
    Ok(digest)
}

fn installer_digest_request(url: &str) -> reqwest::RequestBuilder {
    // Include archived releases: a project's pinned Go version need not be
    // one of the currently supported releases returned by the default feed.
    let metadata_url = if url.starts_with("https://go.dev/dl/") {
        "https://go.dev/dl/?mode=json&include=all"
    } else {
        url
    };
    crate::core::http::shared_client().get(metadata_url)
}

/// Look up one Go tarball digest in go.dev's release metadata JSON.
fn go_tarball_digest(metadata: &serde_json::Value, tarball_url: &str) -> Result<String> {
    const EMPTY: &[serde_json::Value] = &[];
    let filename = tarball_url
        .rsplit('/')
        .next()
        .context("Tarball URL has no file component")?;
    for release in metadata
        .as_array()
        .context("go.dev release metadata is not a JSON array")?
    {
        for file in release
            .get("files")
            .and_then(serde_json::Value::as_array)
            .map_or(EMPTY, Vec::as_slice)
        {
            if file.get("filename").and_then(serde_json::Value::as_str) == Some(filename)
                && let Some(digest) = file.get("sha256").and_then(serde_json::Value::as_str)
            {
                return Ok(digest.to_string());
            }
        }
    }
    anyhow::bail!("no matching release file")
}

/// Pin each installer using an explicit caller checksum or a digest resolved
/// over TLS. The generated build step verifies the downloaded bytes.
fn pinned_dockerfile(
    manager: &ContainerManager,
    base: &str,
    runtime_refs: &[(&str, &str)],
    supplied: &InstallerDigests,
) -> Result<String> {
    let draft = manager.generate_dockerfile(base, runtime_refs, &InstallerDigests::new());
    anyhow::ensure!(
        draft.runtime_errors.is_empty(),
        "Cannot generate a container that satisfies project runtime requests: {}",
        draft.runtime_errors.join("; ")
    );
    for url in supplied.keys() {
        anyhow::ensure!(
            draft.unpinned_urls.contains(url),
            "Installer digest URL is not required by this project: {url}"
        );
    }
    if draft.unpinned_urls.is_empty() {
        return Ok(draft.content);
    }

    let urls: Vec<_> = draft
        .unpinned_urls
        .into_iter()
        .filter(|url| !supplied.contains_key(url))
        .collect();
    let mut digests = supplied.clone();
    if !urls.is_empty() {
        digests = crate::cli::tea::run_blocking_future(async move {
            for url in &urls {
                let digest = resolve_installer_digest(url)
                    .await
                    .with_context(|| format!("Failed to pin {url} for verification"))?;
                digests.insert(url.clone(), digest);
            }
            Ok::<InstallerDigests, anyhow::Error>(digests)
        })??;
    }

    let verified = manager.generate_dockerfile(base, runtime_refs, &digests);
    anyhow::ensure!(
        verified.unpinned_urls.is_empty(),
        "Could not pin digests for {} (refusing to generate a Dockerfile that runs unverified downloads as root)",
        verified.unpinned_urls.join(", ")
    );
    Ok(verified.content)
}

fn format_running_container_summary(
    containers: &[crate::core::container::ContainerInfo],
) -> Vec<String> {
    containers
        .iter()
        .map(|c| {
            format!(
                "{} {} ({})",
                "•",
                crate::cli::style::sanitize_terminal_text(&c.name),
                crate::cli::style::sanitize_terminal_text(&c.image)
            )
        })
        .collect()
}

fn check_container_exit_code(exit_code: i32) -> Result<()> {
    if exit_code != 0 {
        // Propagate exit status through ProcessExit so bin/omg.rs::finish
        // flushes pending audit events and telemetry instead of terminating
        // immediately via std::process::exit.
        return Err(crate::cli::ProcessExit(exit_code).into());
    }
    Ok(())
}

fn dockerfile_not_found_error(dockerfile_path: &std::path::Path) -> Result<()> {
    use crate::cli::packages::execute_cmd;
    let error_msg = format!(
        "Dockerfile not found: {}",
        crate::cli::style::sanitize_terminal_text(&dockerfile_path.display().to_string())
    );
    execute_cmd(Components::error_with_suggestion(
        &error_msg,
        "Use -f/--dockerfile to specify a path",
    ))
}

fn format_container_list_rows(containers: &[crate::core::container::ContainerInfo]) -> Vec<String> {
    containers
        .iter()
        .map(|c| {
            let safe_id: String = crate::cli::style::sanitize_terminal_text(&c.id)
                .chars()
                .take(12)
                .collect();
            format!(
                "{:<12} {:<20} {:<25} {}",
                safe_id,
                crate::cli::style::sanitize_terminal_text(&c.name),
                crate::cli::style::sanitize_terminal_text(&c.image),
                crate::cli::style::sanitize_terminal_text(&c.status)
            )
        })
        .collect()
}

fn format_image_list_rows(images: &[crate::core::container::ImageInfo]) -> Vec<String> {
    images
        .iter()
        .map(|img| {
            let safe_id: String = crate::cli::style::sanitize_terminal_text(&img.id)
                .chars()
                .take(12)
                .collect();
            format!(
                "{:<30} {:<15} {:<12} {}",
                crate::cli::style::sanitize_terminal_text(&img.repository),
                crate::cli::style::sanitize_terminal_text(&img.tag),
                safe_id,
                crate::cli::style::sanitize_terminal_text(&img.size)
            )
        })
        .collect()
}

fn is_interactive_stdio() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Show container runtime status
pub fn status() -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let output = if let Some(runtime) = detect_runtime() {
        let runtime_str = runtime.to_string();
        let manager = ContainerManager::with_runtime(runtime);

        // List running containers
        match manager.list_running() {
            Ok(containers) if !containers.is_empty() => {
                let container_list = format_running_container_summary(&containers);

                Cmd::batch([
                    Cmd::header("Container Status", format!("Runtime: {runtime_str}")),
                    Cmd::spacer(),
                    Cmd::card("Running Containers", container_list),
                    Components::complete("Container status retrieved"),
                ])
            }
            Ok(_) => Cmd::batch([
                Cmd::header("Container Status", format!("Runtime: {runtime_str}")),
                Cmd::spacer(),
                Cmd::info("No running containers"),
            ]),
            Err(e) => return Err(e).context("Failed to list containers"),
        }
    } else {
        anyhow::bail!(
            "No container runtime detected. Install Docker or Podman to use container features."
        );
    };

    execute_cmd(output)?;
    Ok(())
}

/// Run a command in a container
#[expect(clippy::too_many_arguments)] // Container config has many options
pub fn run(
    image: &str,
    command: &[String],
    name: Option<String>,
    detach: bool,
    interactive: bool,
    env: &[String],
    volumes: &[String],
    workdir: Option<String>,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    // SECURITY: Validate image name and container name
    validate_container_ref("image", image)?;
    if let Some(ref n) = name
        && validate_container_ref("container", n).is_err()
    {
        return execute_cmd(Components::error_with_suggestion(
            "Invalid container name",
            "Container names must be alphanumeric with hyphens or underscores only",
        ));
    }

    // Parse user inputs before emitting any UI so malformed env/volume
    // entries fail fast without a dangling loading message.
    let env_pairs = parse_env_vars(env)?;
    let volume_pairs = parse_volumes(volumes)?;

    let manager = ContainerManager::new()?;

    execute_cmd(Components::loading(format!(
        "Running in {image} container..."
    )))?;

    let config = ContainerConfig {
        image: image.to_string(),
        name,
        interactive: interactive && !detach,
        rm: !detach,
        env: env_pairs,
        volumes: volume_pairs,
        workdir,
    };

    let cmd_refs: Vec<&str> = command.iter().map(String::as_str).collect();
    // Detached runs must actually pass --detach; previously the flag only
    // disabled --rm/-it and the container still blocked the terminal.
    let exit_code = if detach {
        manager.run_detached(&config, &cmd_refs)?
    } else {
        manager.run(&config, &cmd_refs)?
    };

    check_container_exit_code(exit_code)
}

/// Start an interactive shell in a container
pub fn shell(
    image: Option<String>,
    workdir: Option<String>,
    env: &[String],
    volumes: &[String],
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    if let Some(ref img) = image {
        validate_container_ref("image", img)?;
    }

    let mut env_pairs = parse_env_vars(env)?;
    let mut volume_pairs = parse_volumes(volumes)?;

    let manager = ContainerManager::new()?;
    let cwd = std::env::current_dir()?;

    let mut config = if let Some(img) = image {
        ContainerConfig {
            image: img,
            ..dev_container_config(&cwd)
        }
    } else {
        dev_container_config(&cwd)
    };

    // Merge env and volumes
    config.env.append(&mut env_pairs);
    config.volumes.append(&mut volume_pairs);

    // Override workdir if specified
    if workdir.is_some() {
        config.workdir = workdir;
    }

    let safe_image = crate::cli::style::sanitize_terminal_text(&config.image);
    let safe_cwd = crate::cli::style::sanitize_terminal_text(&cwd.display().to_string());
    let mut details = vec![
        format!("Image: {safe_image}"),
        format!("Mount: {safe_cwd} → /app"),
    ];

    if !config.env.is_empty() {
        details.push(format!("Environment: {} variable(s)", config.env.len()));
    }
    if config.volumes.len() > 1 {
        details.push(format!("Additional mounts: {}", config.volumes.len() - 1));
    }

    execute_cmd(Cmd::batch([
        Components::loading(format!("Starting shell in {safe_image} container...")),
        Cmd::card("Container Configuration", details),
    ]))?;

    let exit_code = manager.shell(&config)?;

    check_container_exit_code(exit_code)
}

/// Build a container image
pub fn build(
    dockerfile: Option<String>,
    tag: &str,
    no_cache: bool,
    build_args: &[String],
    target: &Option<String>,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    validate_container_ref("image", tag)?;
    if let Some(ref df) = dockerfile
        && let Err(e) = crate::core::security::validate_relative_path(df)
    {
        return execute_cmd(Components::error_with_suggestion(
            "Invalid Dockerfile path",
            format!("Path validation failed: {e}"),
        ));
    }

    let manager = ContainerManager::new()?;
    let cwd = std::env::current_dir()?;

    let dockerfile_path = dockerfile.map_or_else(
        || std::path::PathBuf::from("Dockerfile"),
        std::path::PathBuf::from,
    );

    if !dockerfile_path.exists() {
        return dockerfile_not_found_error(&dockerfile_path);
    }

    let safe_tag = crate::cli::style::sanitize_terminal_text(tag);
    let safe_dockerfile =
        crate::cli::style::sanitize_terminal_text(&dockerfile_path.display().to_string());
    let mut build_details = vec![
        format!("Tag: {safe_tag}"),
        format!("Dockerfile: {safe_dockerfile}"),
    ];

    if no_cache {
        build_details.push("Cache: Disabled".to_string());
    }

    if let Some(t) = target {
        build_details.push(format!(
            "Target: {}",
            crate::cli::style::sanitize_terminal_text(t)
        ));
    }

    execute_cmd(Cmd::batch([
        Components::loading(format!("Building image: {safe_tag}")),
        Cmd::card("Build Configuration", build_details),
    ]))?;

    manager.build_with_options(
        &dockerfile_path,
        tag,
        &cwd,
        no_cache,
        build_args,
        target.as_deref(),
    )?;

    execute_cmd(Components::complete(format!(
        "Image {safe_tag} built successfully"
    )))?;

    Ok(())
}

/// List running containers
pub fn list() -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let manager = ContainerManager::new()?;

    let containers = manager.list_running()?;

    if containers.is_empty() {
        execute_cmd(Cmd::batch([
            Cmd::header("Running Containers", "No active containers"),
            Cmd::spacer(),
        ]))?;
        return Ok(());
    }

    let container_list = format_container_list_rows(&containers);

    execute_cmd(Cmd::batch([
        Cmd::header(
            "Running Containers",
            format!("{} container(s) running", containers.len()),
        ),
        Cmd::spacer(),
        Cmd::card("Active Containers", container_list),
    ]))?;

    Ok(())
}

/// List container images
pub fn images() -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let manager = ContainerManager::new()?;

    let images = manager.list_images()?;

    if images.is_empty() {
        execute_cmd(Cmd::batch([
            Cmd::header("Container Images", "No images found"),
            Cmd::spacer(),
        ]))?;
        return Ok(());
    }

    let image_list = format_image_list_rows(&images);

    execute_cmd(Cmd::batch([
        Cmd::header(
            "Container Images",
            format!("{} image(s) available", images.len()),
        ),
        Cmd::spacer(),
        Cmd::card("Available Images", image_list),
    ]))?;

    Ok(())
}

/// Pull a container image
pub fn pull(image: &str) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    validate_container_ref("image", image)?;

    let manager = ContainerManager::new()?;

    execute_cmd(Components::loading(format!("Pulling image: {image}")))?;

    manager.pull(image)?;

    execute_cmd(Components::complete(format!(
        "Image {image} pulled successfully"
    )))?;

    Ok(())
}

/// Stop a running container
pub fn stop(container: &str) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    validate_container_ref("container", container)?;

    let manager = ContainerManager::new()?;

    execute_cmd(Components::loading(format!(
        "Stopping container: {container}"
    )))?;

    manager.stop(container)?;

    execute_cmd(Components::complete(format!(
        "Container {container} stopped"
    )))?;

    Ok(())
}

/// Execute a command in a running container
pub fn exec(container: &str, command: &[String]) -> Result<()> {
    validate_container_ref("container", container)?;

    let manager = ContainerManager::new()?;

    let cmd_refs: Vec<&str> = command.iter().map(String::as_str).collect();
    let interactive = is_interactive_stdio();
    let exit_code = manager.exec(container, &cmd_refs, interactive)?;

    check_container_exit_code(exit_code)
}

/// Generate a Dockerfile for the current project
pub fn init(base_image: Option<String>) -> Result<()> {
    init_with_installer_digests(base_image, &[])
}

/// Generate a recipe using explicitly supplied checksums for required installers.
pub fn init_with_installer_digests(base_image: Option<String>, entries: &[String]) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let mut supplied = InstallerDigests::new();
    for entry in entries {
        let (url, digest) = entry
            .split_once('=')
            .context("Invalid installer digest: expected URL=SHA256")?;
        anyhow::ensure!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Installer digest must contain 64 hexadecimal characters: {url}"
        );
        anyhow::ensure!(
            supplied
                .insert(url.to_string(), digest.to_ascii_lowercase())
                .is_none(),
            "Duplicate installer digest URL: {url}"
        );
    }

    let cwd = std::env::current_dir()?;
    let dockerfile_path = cwd.join("Dockerfile.omg");

    ensure_dockerfile_absent(&dockerfile_path)?;

    let requested_base = base_image.unwrap_or_else(|| "ubuntu:24.04".to_string());
    let base = normalized_base_image(&requested_base).to_string();

    let runtimes = project_container_runtimes(&cwd)?;

    // Dockerfile generation is pure; avoid probing container engines.
    let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);

    let runtime_refs: Vec<(&str, &str)> = runtimes
        .iter()
        .map(|(r, v)| (r.as_str(), v.as_str()))
        .collect();

    let dockerfile = pinned_dockerfile(&manager, &base, &runtime_refs, &supplied)?;

    // `COPY . .` must never embed untracked credentials or repository data.
    ensure_dockerignore(&cwd)?;

    create_new_dockerfile(&dockerfile_path, dockerfile.as_bytes())?;

    let mut details = vec![format!(
        "Base image: {}",
        crate::cli::style::sanitize_terminal_text(&base)
    )];
    if !runtimes.is_empty() {
        details.push("Detected runtimes:".to_string());
        for (rt, ver) in &runtimes {
            let request = if ver == "system" {
                "distribution default (no version pin)".to_string()
            } else {
                crate::cli::style::sanitize_terminal_text(ver)
            };
            details.push(format!(
                "  • {}: {request}",
                crate::cli::style::sanitize_terminal_text(rt)
            ));
        }
    }

    execute_cmd(Cmd::batch([
        Cmd::success("Created Dockerfile.omg"),
        Cmd::card("Configuration", details),
        Cmd::info(
            "Generated image package and runtime CVE coverage is unknown. Building it requires an explicit security review.",
        ),
        Cmd::println("\n  Build with:"),
        Cmd::println("    omg container build -f Dockerfile.omg -t myapp"),
    ]))?;

    Ok(())
}

fn ensure_dockerfile_absent(dockerfile_path: &std::path::Path) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    match std::fs::symlink_metadata(dockerfile_path) {
        Ok(_) => execute_cmd(Components::error_with_suggestion(
            "Dockerfile.omg already exists",
            "Remove it first or use a different name",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to inspect {}", dockerfile_path.display()))
        }
    }
}

fn project_container_runtimes(cwd: &std::path::Path) -> Result<Vec<(String, String)>> {
    let mut runtimes: std::collections::BTreeMap<_, _> =
        crate::hooks::detect_versions(cwd)?.into_iter().collect();
    for (manifest, runtime, version) in [
        ("package.json", "node", "system"),
        ("Cargo.toml", "rust", "stable"),
        ("go.mod", "go", "system"),
        ("pyproject.toml", "python", "system"),
        ("requirements.txt", "python", "system"),
    ] {
        if cwd.join(manifest).exists() {
            runtimes
                .entry(runtime.to_string())
                .or_insert_with(|| version.to_string());
        }
    }
    Ok(runtimes.into_iter().collect())
}

fn cleanup_failed_dockerfile_write(
    file: std::fs::File,
    path: &std::path::Path,
    err: std::io::Error,
) -> anyhow::Error {
    drop(file);
    let _ = std::fs::remove_file(path);
    err.into()
}

fn create_new_dockerfile(path: &std::path::Path, contents: &[u8]) -> Result<()> {
    create_new_dockerfile_with(path, |file| {
        file.write_all(contents).and_then(|()| file.sync_all())
    })
}

fn create_new_dockerfile_with(
    path: &std::path::Path,
    write_and_sync: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Refusing to overwrite existing {}", path.display()))?;
    if let Err(err) = write_and_sync(&mut file) {
        return Err(cleanup_failed_dockerfile_write(file, path, err));
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ensure_dockerfile_absent_reports_non_not_found_inspection_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"x")?;
        let err = ensure_dockerfile_absent(&blocker.join("Dockerfile.omg"))
            .expect_err("path under regular file must fail inspection");
        assert!(err.to_string().contains("Failed to inspect"));
        Ok(())
    }

    #[test]
    fn container_runtime_requests_preserve_project_version_pins() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("pyproject.toml"),
            "[project]\nname='test'\n",
        )?;
        std::fs::write(directory.path().join(".python-version"), "3.13.2\n")?;
        std::fs::write(directory.path().join("package.json"), "{}")?;
        std::fs::write(directory.path().join(".node-version"), "22.13.1\n")?;
        std::fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname='test'\n",
        )?;
        std::fs::write(directory.path().join("rust-toolchain"), "1.85.0\n")?;
        std::fs::write(directory.path().join("go.mod"), "module test\ngo 1.23.5\n")?;
        let requests: std::collections::BTreeMap<_, _> =
            project_container_runtimes(directory.path())?
                .into_iter()
                .collect();

        assert_eq!(requests.get("python").map(String::as_str), Some("3.13.2"));
        assert_eq!(requests.get("node").map(String::as_str), Some("22.13.1"));
        assert_eq!(requests.get("rust").map(String::as_str), Some("1.85.0"));
        assert_eq!(requests.get("go").map(String::as_str), Some("1.23.5"));
        Ok(())
    }

    #[test]
    fn dedicated_runtime_pins_are_detected_without_a_manifest() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join(".python-version"), "3.13\n")?;

        assert_eq!(
            project_container_runtimes(directory.path())?,
            vec![("python".to_string(), "3.13".to_string())]
        );
        Ok(())
    }

    #[test]
    fn container_generation_refuses_an_unsupported_python_constraint_before_writing() {
        let manager = ContainerManager::with_runtime(ContainerRuntime::Docker);
        let error = pinned_dockerfile(
            &manager,
            "ubuntu:24.04",
            &[("python", ">=3.13")],
            &InstallerDigests::new(),
        )
        .expect_err("unsupported version constraints must not silently become distro defaults");
        assert!(error.to_string().contains("Python") || error.to_string().contains("python"));
    }

    #[test]
    fn unpinned_container_runtimes_explicitly_request_distro_defaults() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("package.json"), "{}")?;
        std::fs::write(directory.path().join("requirements.txt"), "")?;
        let requests: std::collections::BTreeMap<_, _> =
            project_container_runtimes(directory.path())?
                .into_iter()
                .collect();
        assert_eq!(requests.get("node").map(String::as_str), Some("system"));
        assert_eq!(requests.get("python").map(String::as_str), Some("system"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dockerfile_creation_refuses_a_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp directory");
        let outside = directory.path().join("outside");
        let destination = directory.path().join("Dockerfile.omg");
        symlink(&outside, &destination).expect("dangling destination symlink");

        let err = ensure_dockerfile_absent(&destination)
            .expect_err("dangling symlink must fail fast before digest resolution");
        assert!(err.to_string().contains("Dockerfile.omg already exists"));

        create_new_dockerfile(&destination, b"FROM malicious")
            .expect_err("existing symlink must be refused");
        assert!(!outside.exists(), "writer must not follow the symlink");
        assert!(destination.is_symlink());
    }

    #[test]
    fn env_vars_parse_strict_key_value_pairs() {
        let parsed = parse_env_vars(&["A=1".to_string(), "B=".to_string()])
            .expect("valid entries must parse");
        assert_eq!(
            parsed,
            vec![
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), String::new())
            ]
        );

        let err = parse_env_vars(&["NO_SEPARATOR".to_string()])
            .expect_err("malformed entries must be rejected, not dropped");
        assert!(err.to_string().contains("expected KEY=VALUE"), "got: {err}");

        let err =
            parse_env_vars(&["=novalue".to_string()]).expect_err("empty keys must be rejected");
        assert!(err.to_string().contains("empty KEY"), "got: {err}");
        assert!(!err.to_string().contains("novalue"));
    }

    #[test]
    fn volumes_reject_mode_suffixes_instead_of_truncating() {
        let parsed = parse_volumes(&["/tmp:/data".to_string()]).expect("plain mount must parse");
        assert_eq!(parsed, vec![("/tmp".to_string(), "/data".to_string())]);

        // A ':ro' suffix must never be silently truncated into a read-write mount.
        let err = parse_volumes(&["/tmp:/data:ro".to_string()])
            .expect_err("mount options are unsupported and must fail loudly");
        assert!(err.to_string().contains("not supported"), "got: {err}");

        let err = parse_volumes(&["just-a-path".to_string()])
            .expect_err("malformed mounts must be rejected, not dropped");
        assert!(
            err.to_string().contains("expected HOST:CONTAINER"),
            "got: {err}"
        );
    }

    #[test]
    fn container_refs_reject_shell_operators_and_control_chars() {
        assert!(validate_container_ref("image", "ubuntu:24.04").is_ok());
        assert!(validate_container_ref("container", "my-app_1").is_ok());
        assert!(validate_container_ref("image", "evil;rm").is_err());
        assert!(validate_container_ref("container", "a|b").is_err());
        assert!(validate_container_ref("image", "a&b").is_err());
        assert!(validate_container_ref("image", "a\u{0}b").is_err());
        assert!(
            run(
                "ubuntu:24.04",
                &[],
                Some("-evil".to_string()),
                false,
                false,
                &[],
                &[],
                None
            )
            .is_err()
        );
        assert!(
            shell(Some("evil;rm".to_string()), None, &[], &[]).is_err(),
            "shell() must validate image references before probing container runtimes"
        );
        assert!(
            shell(
                Some("ubuntu:24.04".to_string()),
                None,
                &["INVALID_ENV".to_string()],
                &[],
            )
            .is_err(),
            "shell() must reject malformed env after validating a good image"
        );
        assert!(
            shell(None, None, &["INVALID_ENV".to_string()], &[]).is_err(),
            "shell() without an image override must still reject malformed env"
        );
        for bad_tag in [
            "",
            "app\u{202e}tag",
            "app\u{200b}tag",
            "app;rm",
            "app tag",
            "$(whoami)",
            "`id`",
            "app|cat",
            "app&bg",
            "-leading-dash",
        ] {
            assert!(
                build(None, bad_tag, false, &[], &None).is_err(),
                "build() must reject invalid tag {bad_tag:?}"
            );
        }
        assert!(
            run(
                "ubuntu:24.04",
                &[],
                Some("bad name".to_string()),
                false,
                false,
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }

    /// Go tarball digests come from go.dev's published release metadata,
    /// matched by exact filename.
    #[test]
    fn go_tarball_digest_matches_the_release_file() {
        let metadata: serde_json::Value = serde_json::from_str(
            r#"[
                {
                    "version": "go1.22.5",
                    "files": [
                        {
                            "filename": "go1.22.5.src.tar.gz",
                            "sha256": "baaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        },
                        {
                            "filename": "go1.22.5.linux-amd64.tar.gz",
                            "sha256": "caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        }
                    ]
                }
            ]"#,
        )
        .expect("fixture json");

        let digest = go_tarball_digest(&metadata, "https://go.dev/dl/go1.22.5.linux-amd64.tar.gz")
            .expect("digest found");
        assert_eq!(
            digest,
            "caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        let error = go_tarball_digest(&metadata, "https://go.dev/dl/go9.9.9.linux-amd64.tar.gz")
            .expect_err("unknown version must fail");
        assert!(
            error.to_string().contains("no matching release file"),
            "{error}"
        );
    }

    #[test]
    fn go_digest_request_fetches_release_metadata_instead_of_the_tarball() {
        let go_url = "https://go.dev/dl/go1.22.5.linux-amd64.tar.gz";
        let request = installer_digest_request(go_url)
            .build()
            .expect("Go request");
        assert_eq!(
            request.url().as_str(),
            "https://go.dev/dl/?mode=json&include=all"
        );
        assert_eq!(request.method(), reqwest::Method::GET);

        let script_url = "https://sh.rustup.rs";
        let request = installer_digest_request(script_url)
            .build()
            .expect("script request");
        assert_eq!(request.url().as_str(), "https://sh.rustup.rs/");
    }

    #[test]
    fn container_formatting_exit_codes_validation_and_cleanup_helpers_cover_branches() {
        let containers = vec![crate::core::container::ContainerInfo {
            id: "0123456789abcdef9999".to_string(),
            name: "web\x1b[31m".to_string(),
            image: "nginx:latest".to_string(),
            status: "Up 2m".to_string(),
        }];
        let summary = format_running_container_summary(&containers);
        assert!(summary[0].contains("web[31m"));
        let rows = format_container_list_rows(&containers);
        assert!(rows[0].contains("0123456789ab"));

        let images = vec![crate::core::container::ImageInfo {
            id: "fedcba9876543210".to_string(),
            repository: "alpine\x1b[31m".to_string(),
            tag: "3.20".to_string(),
            size: "7MB".to_string(),
        }];
        let img_rows = format_image_list_rows(&images);
        assert!(img_rows[0].contains("alpine[31m"));

        check_container_exit_code(0).expect("zero exit is ok");
        let exit_err = check_container_exit_code(7).expect_err("nonzero exit must fail");
        assert_eq!(
            exit_err.downcast_ref::<crate::cli::ProcessExit>(),
            Some(&crate::cli::ProcessExit(7))
        );

        let _ = is_interactive_stdio();

        assert!(shell(Some("bad;img".to_string()), None, &[], &[]).is_err());
        assert!(
            build(
                Some("../Dockerfile".to_string()),
                "app:latest",
                false,
                &[],
                &None,
            )
            .is_err()
        );
        assert!(dockerfile_not_found_error(std::path::Path::new("missing/Dockerfile")).is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Dockerfile");
        let file = std::fs::File::create(&path).expect("create file");
        let err = cleanup_failed_dockerfile_write(file, &path, std::io::Error::other("write fail"));
        assert!(err.to_string().contains("write fail"));
        assert!(!path.exists());

        let write_fail_path = dir.path().join("Dockerfile.fail");
        let write_err =
            create_new_dockerfile_with(&write_fail_path, |_| Err(std::io::Error::other("disk")))
                .expect_err("failed write must clean up file");
        assert!(write_err.to_string().contains("disk"));
        assert!(!write_fail_path.exists());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn container_commands_dispatch_with_fake_runtime() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let fake_podman = dir.path().join("podman");
        std::fs::write(
            &fake_podman,
            "#!/bin/sh\n\
             case \"$1\" in\n\
               --version) echo 'podman 5.0.0'; exit 0 ;;\n\
               ps) printf '0123456789abcdef\\tweb\\tnginx:latest\\tUp 2m\\n'; exit 0 ;;\n\
               images) printf 'alpine\\t3.20\\tfedcba9876543210\\t7MB\\n'; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
        )
        .expect("write fake podman");
        std::fs::set_permissions(&fake_podman, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake podman");

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("PATH", Some(dir.path().to_str().expect("utf8 path"))),
            ],
            || {
                status().expect("status");
                list().expect("list");
                images().expect("images");
                exec("web", &["echo".to_string()]).expect("exec");
                shell(Some("alpine:3.20".to_string()), None, &[], &[]).expect("shell");
                assert!(
                    build(
                        Some("definitely-missing-dockerfile.omg".to_string()),
                        "app:latest",
                        false,
                        &[],
                        &None,
                    )
                    .is_err()
                );
            },
        );
    }
}
