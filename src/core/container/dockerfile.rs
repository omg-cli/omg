//! Dockerfile generation, image family detection, and `.dockerignore` protection.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};

use super::review::GENERATED_RECIPE_MARKER;

/// SHA-256 digests for remote installer content a generated Dockerfile
/// executes, keyed by URL. Captured over TLS at generation time so the
/// root build step can prove it re-downloads the exact same bytes.
pub type InstallerDigests = BTreeMap<String, String>;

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

/// Recursive `**/` patterns keeping untracked credentials and repository
/// internals out of nested directories (e.g. `services/api/.env`,
/// `certs/server.key`, `sub/.omg/`).
const DOCKERIGNORE_RECURSIVE_ENTRIES: &[&str] = &[
    "**/.git",
    "**/.env",
    "**/.env.*",
    "!**/.env.example",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/.omg/",
];

/// Root-level exclusion entries appended immediately after
/// [`DOCKERIGNORE_MARKER`] so existing CLI contracts see the exact trailing
/// protection block while nested secrets are still excluded above it.
const DOCKERIGNORE_ENTRIES: &[&str] = &[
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
    const MAX_IGNORE_BYTES: u64 = 1024 * 1024;
    let existing =
        crate::core::env::files::read_optional_utf8(ignore_path, "ignore file", MAX_IGNORE_BYTES)?;
    if existing.is_none() && !create {
        return Ok(());
    }
    let existing = existing.unwrap_or_default();
    // Docker applies the last matching rule. Only a complete trailing block
    // can establish protection in the presence of arbitrary user negations.
    let mut protection = String::new();
    for entry in DOCKERIGNORE_RECURSIVE_ENTRIES {
        writeln!(&mut protection, "{entry}").context("Failed to format .dockerignore entry")?;
    }
    writeln!(&mut protection, "{DOCKERIGNORE_MARKER}")
        .context("Failed to format .dockerignore marker")?;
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

/// Whether an image reference consists only of safe Docker-reference
/// characters. Anything else (shell metacharacters, whitespace, option-like
/// prefixes, traversal) must never reach a generated Dockerfile.
pub(crate) fn normalized_base_image(image: &str) -> &str {
    if crate::core::security::validate_image_ref(image).is_ok() {
        image
    } else {
        let safe_image = crate::cli::style::sanitize_terminal_text(image);
        tracing::warn!("Refusing unsafe base image {safe_image:?}; falling back to ubuntu:24.04");
        "ubuntu:24.04"
    }
}

/// Package-manager family selected from the image repository name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ImageFamily {
    Debian,
    Arch,
    Alpine,
    Fedora,
    Rhel,
    OpenSuse,
    Unknown,
}

pub(super) fn image_family(image: &str) -> ImageFamily {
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

/// Detect the best shell for a container image
pub(super) fn detect_container_shell(image: &str) -> &'static str {
    if image_family(image) == ImageFamily::Alpine {
        "/bin/sh"
    } else {
        "/bin/bash"
    }
}

fn parse_numeric_major(version: &str) -> Option<&str> {
    version
        .split('.')
        .next()
        .filter(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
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
        "go" if version == "system" && family == ImageFamily::Debian => {
            Some("golang-go".to_string())
        }
        "go" if version == "system"
            && matches!(family, ImageFamily::Arch | ImageFamily::Alpine) =>
        {
            Some("go".to_string())
        }
        "go" if version == "system" => Some("golang".to_string()),
        "java" if family == ImageFamily::Arch => Some("jdk-openjdk".to_string()),
        "java" if family == ImageFamily::Alpine => Some(format!(
            "openjdk{}",
            parse_numeric_major(version).unwrap_or("21")
        )),
        "java"
            if matches!(
                family,
                ImageFamily::Fedora | ImageFamily::Rhel | ImageFamily::OpenSuse
            ) =>
        {
            Some(format!(
                "java-{}-openjdk-devel",
                parse_numeric_major(version).unwrap_or("21")
            ))
        }
        "java" if family == ImageFamily::Debian => Some("default-jdk".to_string()),
        "java" => Some("java".to_string()),
        "ruby" => Some("ruby".to_string()),
        _ => None,
    }
}

/// Append the distribution-appropriate package-install command for `package`
/// to a generated Dockerfile. Emits a warning comment for unknown base-image
/// families instead of guessing a package manager, and fails closed if
/// `package` does not pass strict package-name validation.
fn push_package_install(dockerfile: &mut String, base_image: &str, package: &str) {
    if let Err(error) = crate::core::security::validate_package_name(package) {
        let safe_package = crate::cli::style::sanitize_terminal_text(package);
        tracing::warn!(
            package = %safe_package,
            %error,
            "Refusing unsafe system package name in generated Dockerfile"
        );
        let _ = writeln!(
            dockerfile,
            "RUN printf '%s\\n' 'OMG refused unsafe package name' >&2; exit 1\n"
        );
        return;
    }
    let _ = writeln!(dockerfile, "# Install {package}");
    match image_family(base_image) {
        ImageFamily::Debian => {
            let _ = writeln!(
                dockerfile,
                "RUN apt-get update && apt-get install -y {package} && rm -rf /var/lib/apt/lists/*\n"
            );
        }
        ImageFamily::Arch => {
            let _ = writeln!(dockerfile, "RUN pacman -S --noconfirm {package}\n");
        }
        ImageFamily::Alpine => {
            let _ = writeln!(dockerfile, "RUN apk add --no-cache {package}\n");
        }
        ImageFamily::Fedora | ImageFamily::Rhel => {
            let _ = writeln!(
                dockerfile,
                "RUN dnf install -y {package} && dnf clean all\n"
            );
        }
        ImageFamily::OpenSuse => {
            let _ = writeln!(
                dockerfile,
                "RUN zypper install -y {package} && zypper clean\n"
            );
        }
        ImageFamily::Unknown => {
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
}

fn push_runtime_request_failure(dockerfile: &mut String, runtime: &str) {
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
    anyhow::ensure!(
        runtime != "bun" || version != "system",
        "Bun container system requests are unsupported; choose an explicit version or a custom Dockerfile"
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
    let _ = writeln!(
        dockerfile,
        "# WARNING: no pinned digest for {url}; this download executes unverified"
    );
}

pub(super) fn generate_dockerfile(
    base_image: &str,
    runtimes: &[(&str, &str)],
    installer_digests: &InstallerDigests,
) -> GeneratedDockerfile {
    let base_image = normalized_base_image(base_image);

    let mut dockerfile = format!("FROM {base_image}\n\n");
    dockerfile.push_str(GENERATED_RECIPE_MARKER);
    dockerfile.push('\n');
    dockerfile.push_str("LABEL maintainer=\"OMG Team\"\n\n");
    let mut unpinned_urls = Vec::new();
    let mut runtime_errors = Vec::new();

    // Install common dependencies based on base image
    match image_family(base_image) {
        ImageFamily::Debian => {
            dockerfile.push_str("RUN apt-get update && apt-get install -y \\\n");
            dockerfile.push_str("    curl wget git build-essential ca-certificates \\\n");
            dockerfile.push_str("    && rm -rf /var/lib/apt/lists/*\n\n");
        }
        ImageFamily::Arch => {
            dockerfile.push_str("RUN pacman -Syu --noconfirm && pacman -S --noconfirm \\\n");
            dockerfile.push_str("    curl wget git base-devel\n\n");
        }
        ImageFamily::Alpine => {
            dockerfile.push_str("RUN apk add --no-cache \\\n");
            dockerfile.push_str("    curl wget git build-base\n\n");
        }
        ImageFamily::Fedora => {
            dockerfile.push_str(
                "RUN dnf install -y curl wget git gcc gcc-c++ make ca-certificates && dnf clean all\n\n",
            );
        }
        ImageFamily::Rhel | ImageFamily::OpenSuse | ImageFamily::Unknown => {}
    }

    // Install runtimes
    for (runtime, version) in runtimes {
        if let Err(error) = crate::core::security::validate_package_name(runtime) {
            tracing::warn!("Skipping runtime {runtime:?} in generated Dockerfile: {error}");
            runtime_errors.push(format!("Invalid runtime name {runtime:?}: {error}"));
            dockerfile.push_str("RUN printf '%s\\n' 'OMG invalid runtime request' >&2; exit 1\n\n");
            continue;
        }
        let version = version
            .strip_prefix('v')
            .or_else(|| version.strip_prefix('V'))
            .filter(|numeric| {
                numeric
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            })
            .unwrap_or(version);
        if !version.is_empty()
            && let Err(error) = crate::core::security::validate_runtime_version(version)
        {
            runtime_errors.push(format!(
                "{runtime}: unsupported version request {version:?}: {error}; use a numeric pin or system"
            ));
            push_runtime_request_failure(&mut dockerfile, runtime);
            continue;
        }
        let system_package = if version == "system" || !is_debian_base(base_image) {
            runtime_system_package(base_image, runtime, version)
        } else {
            None
        };
        if (version == "system" || system_package.is_some())
            && !push_package_install_supported(base_image)
        {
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
        if let Some(package) = system_package {
            if version == "system" {
                let _ = writeln!(
                    dockerfile,
                    "# {runtime}: distribution default (no version pin)"
                );
            } else {
                let _ = writeln!(
                    dockerfile,
                    "# {runtime}: distribution default; required version {version}"
                );
            }
            push_package_install(&mut dockerfile, base_image, &package);
            if let Some(check) = &version_check {
                let _ = writeln!(dockerfile, "{check}\n");
            }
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
        match *runtime {
            "node" => {
                dockerfile.push_str("# Install Node.js\n");
                dockerfile.push_str("ENV NODE_VERSION=");
                // NodeSource accepts numeric majors. Only an unspecified
                // legacy request uses the fixed fallback; unresolved aliases
                // have already been refused above.
                let node_major = parse_numeric_major(version).unwrap_or("20");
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
                    "RUN curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL -o /tmp/nodesource-setup.sh {setup_url} \\"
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
                    "RUN curl --proto '=https' --proto-redir '=https' --tlsv1.2 -sSf -o /tmp/omg-rustup-init.sh \\"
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
                let go_ver = if version.is_empty() {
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
                    "RUN curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL -o /tmp/omg-go.tar.gz {go_url} \\"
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
                    "RUN curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL -o /tmp/omg-bun-install.sh {BUN_INSTALL_URL} \\"
                );
                if let Some(line) = digest_check {
                    let _ = writeln!(dockerfile, "{line}");
                }
                if version.is_empty() {
                    dockerfile.push_str("    && bash /tmp/omg-bun-install.sh \\\n");
                } else {
                    let _ = writeln!(
                        dockerfile,
                        "    && bash /tmp/omg-bun-install.sh \"bun-v{version}\" \\"
                    );
                }
                dockerfile.push_str("    && rm -f /tmp/omg-bun-install.sh\n");
                dockerfile.push_str("ENV PATH=$PATH:/root/.bun/bin\n\n");
            }
            "java" => {
                dockerfile.push_str("# Install Java\n");
                let java_pkg = parse_numeric_major(version).map_or_else(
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

    let shell = detect_container_shell(base_image);
    dockerfile.push_str("WORKDIR /app\n\n");
    dockerfile.push_str("# Copy project files\n");
    dockerfile.push_str("COPY . .\n\n");
    let _ = writeln!(dockerfile, "CMD [\"{shell}\"]");

    GeneratedDockerfile {
        content: dockerfile,
        unpinned_urls,
        runtime_errors,
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn dockerignore_appends_newline_when_existing_file_lacks_one() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join(".dockerignore"), "target").expect("write without newline");
        ensure_dockerignore(dir.path()).expect("append protection");
        let content = std::fs::read_to_string(dir.path().join(".dockerignore")).expect("read");
        assert!(content.starts_with("target\n"));
        assert!(content.contains(DOCKERIGNORE_MARKER));
    }

    #[test]
    fn system_packages_cover_arch_alpine_and_unknown_families() {
        assert_eq!(
            runtime_system_package("archlinux:latest", "go", "system").as_deref(),
            Some("go")
        );
        assert_eq!(
            runtime_system_package("alpine:3.21", "java", "17.0.1").as_deref(),
            Some("openjdk17")
        );
        assert_eq!(
            runtime_system_package("custom/image:1", "java", "system").as_deref(),
            Some("java")
        );
    }

    #[test]
    fn push_package_install_rejects_unsafe_package_names() {
        let mut dockerfile = String::new();
        push_package_install(&mut dockerfile, "ubuntu:24.04", "bad;pkg\u{1b}[31m");
        assert!(dockerfile.contains("OMG refused unsafe package name"));
    }

    #[test]
    fn bun_with_empty_version_invokes_unversioned_installer() {
        let generated =
            generate_dockerfile("ubuntu:24.04", &[("bun", "")], &InstallerDigests::new());
        assert!(generated.runtime_errors.is_empty());
        assert!(
            generated
                .content
                .contains("    && bash /tmp/omg-bun-install.sh \\\n")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_package_install_rejects_malformed_package_names() {
        for bad in [
            "curl; id",
            "pkg && whoami",
            "$(reboot)",
            "pkg\nRUN evil",
            "-flag",
            "",
        ] {
            let mut out = String::new();
            push_package_install(&mut out, "ubuntu:24.04", bad);
            assert!(
                out.contains("exit 1") && !out.contains("apt-get install"),
                "unsafe package {bad:?} must not interpolate into RUN: {out}"
            );
        }

        let mut ok = String::new();
        push_package_install(&mut ok, "ubuntu:24.04", "nodejs");
        assert!(ok.contains("apt-get install -y nodejs"));
    }
}
