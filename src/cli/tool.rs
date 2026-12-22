mod gem;

use crate::cli::{CliContext, LocalCommandRunner, ToolCommands};
use anyhow::{Context, Result};
use console::user_attended;
use dialoguer::{Select, theme::ColorfulTheme};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cli::style;
#[cfg(test)]
use crate::runtimes::npm::ManagedNpm;
use crate::runtimes::npm::install_reviewed_npm;

pub(crate) const ALLOW_NPM_SCRIPTS_ENV: &str = "OMG_TOOL_DANGEROUSLY_ALLOW_ALL_NPM_SCRIPTS";
#[cfg(test)]
const ALLOW_PIP_SDISTS_ENV: &str = "OMG_TOOL_ALLOW_PIP_SDISTS";
const ALLOW_CARGO_UNLOCKED_ENV: &str = "OMG_TOOL_ALLOW_CARGO_UNLOCKED";
const ALLOW_HOST_ENV: &str = "OMG_TOOL_ALLOW_HOST_ENV";
pub(crate) const ALLOW_UNVERIFIED_ENV: &str = "OMG_TOOL_ALLOW_UNVERIFIED";
const ALLOW_GO_CGO_ENV: &str = "OMG_TOOL_ALLOW_GO_CGO";
#[cfg(test)]
const ALLOW_GO_TOOLCHAIN_ENV: &str = "OMG_TOOL_ALLOW_GO_TOOLCHAIN_DOWNLOAD";

#[cfg(unix)]
const TOOL_SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub(crate) fn package_is_allowed(variable: &str, package: &str) -> bool {
    std::env::var(variable).is_ok_and(|value| {
        value
            .split(',')
            .map(str::trim)
            .any(|allowed| !allowed.is_empty() && allowed == package)
    })
}

pub(crate) fn host_environment_is_allowed(manager: &str, package: &str) -> bool {
    package_is_allowed(ALLOW_HOST_ENV, &format!("{manager}:{package}"))
}

fn restrict_manager_process(command: &mut Command) {
    // Package-manager builds are non-interactive children of OMG. Closing
    // stdin prevents publisher-controlled install hooks from borrowing the
    // caller's terminal to request credentials or sudo authentication.
    command.stdin(std::process::Stdio::null());
}

#[cfg(target_os = "linux")]
fn restricted_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
) -> Result<Command> {
    let mut command = manager_command(
        crate::core::privilege::root_controlled_program_path("setpriv")?,
        staging_dir,
    );
    command
        .arg("--no-new-privs")
        .arg("--")
        .arg(program.as_ref());
    Ok(command)
}

#[cfg(not(target_os = "linux"))]
fn restricted_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
) -> Result<Command> {
    Ok(manager_command(program, staging_dir))
}

fn validate_managed_package(manager: &str, package: &str) -> Result<()> {
    crate::core::security::validate_package_name(package)?;
    let registry_name = |value: &str| {
        !value.is_empty()
            && value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_.+".contains(character))
    };
    let valid = match manager {
        "npm" => crate::core::security::npm::NpmSpec::parse(package).is_ok(),
        "gem" => gem::parse_request(package).is_ok(),
        "cargo" => crate::runtimes::cargo_tool::validate_request(package).is_ok(),
        "pip" => crate::runtimes::pip_tool::validate_request(package).is_ok(),
        "pacman" => !package.contains('/') && !package.contains('@') && registry_name(package),
        "go" => crate::runtimes::go_tool::validate_request(package).is_ok(),
        _ => false,
    };
    if !valid {
        anyhow::bail!(
            "Invalid {manager} registry package '{package}': paths, URLs, Git shorthands, and alternate sources are not accepted by omg tool"
        );
    }
    Ok(())
}

pub(crate) fn active_security_overrides(manager: &str, package: &str) -> Vec<&'static str> {
    let mut active = Vec::new();
    if manager == "npm" && package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, package) {
        active.push(ALLOW_NPM_SCRIPTS_ENV);
    }
    if manager == "cargo" && package_is_allowed(ALLOW_CARGO_UNLOCKED_ENV, package) {
        active.push(ALLOW_CARGO_UNLOCKED_ENV);
    }
    if manager == "go" && package_is_allowed(ALLOW_GO_CGO_ENV, package) {
        active.push(ALLOW_GO_CGO_ENV);
    }
    if host_environment_is_allowed(manager, package) {
        active.push(ALLOW_HOST_ENV);
    }
    if package_is_allowed(ALLOW_UNVERIFIED_ENV, &format!("{manager}:{package}")) {
        active.push(ALLOW_UNVERIFIED_ENV);
    }
    active
}

pub(crate) fn write_security_receipt(
    staging_dir: &Path,
    manager: &str,
    package: &str,
) -> Result<()> {
    let host_environment = host_environment_is_allowed(manager, package);
    let unverified = package_is_allowed(ALLOW_UNVERIFIED_ENV, &format!("{manager}:{package}"));
    let npm_scripts_disabled =
        (manager == "npm").then(|| !package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, package));
    let npm_signatures_verified = (manager == "npm").then_some(!unverified);
    // Hardened pip and go installers unconditionally enforce `--only-binary=:all:`
    // and `GOTOOLCHAIN=local`; report effective installer settings rather than
    // unhonored env overrides.
    let pip_binary_only = (manager == "pip").then_some(true);
    let cargo_locked =
        (manager == "cargo").then(|| !package_is_allowed(ALLOW_CARGO_UNLOCKED_ENV, package));
    let go_checksum_database = (manager == "go").then_some(!host_environment);
    let go_cgo_disabled = (manager == "go").then(|| !package_is_allowed(ALLOW_GO_CGO_ENV, package));
    let go_local_toolchain_only = (manager == "go").then_some(true);
    let executable_hashes = tool_binary_hashes(staging_dir)?;
    let receipt = serde_json::json!({
        "format_version": 1,
        "manager": manager,
        "package": package,
        "source_policy": if host_environment { "host-configured" } else { "pinned-public" },
        "active_overrides": active_security_overrides(manager, package),
        "executable_sha256": executable_hashes,
        "protections": {
            "isolated_environment": !host_environment,
            "installer_stdin_closed": true,
            "linux_no_new_privs": cfg!(target_os = "linux"),
            "npm_scripts_disabled": npm_scripts_disabled,
            "npm_signatures_verified": npm_signatures_verified,
            "pip_binary_only": pip_binary_only,
            "cargo_locked": cargo_locked,
            "go_checksum_database": go_checksum_database,
            "go_cgo_disabled": go_cgo_disabled,
            "go_local_toolchain_only": go_local_toolchain_only,
        }
    });
    let content = serde_json::to_vec_pretty(&receipt).context("Serialize tool security receipt")?;
    crate::core::safe_ops::atomic_write_file_sync(
        staging_dir.join(".omg-security-receipt.json"),
        content,
    )
    .context("Write tool security receipt")
}

fn tool_binary_hashes(install_dir: &Path) -> Result<BTreeMap<String, String>> {
    let canonical_install = fs::canonicalize(install_dir)?;
    let is_venv = install_dir.join("pyvenv.cfg").is_file();
    let mut hashes = BTreeMap::new();
    for directory in tool_binary_dirs(install_dir) {
        if !crate::runtimes::common::is_runtime_payload_dir(&directory) {
            continue;
        }
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if is_venv && is_venv_base_entry(install_dir, &path)? {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() && !metadata.is_symlink() {
                continue;
            }
            let target = fs::canonicalize(&path)?;
            if !target.starts_with(&canonical_install) || !target.is_file() {
                anyhow::bail!("Cannot hash uncontained tool binary: {}", path.display());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if fs::metadata(&target)?.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            let mut file = fs::File::open(&target)?;
            let mut hasher = Sha256::new();
            let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            let relative = path.strip_prefix(install_dir).unwrap_or(&path);
            hashes.insert(
                relative.to_string_lossy().replace('\\', "/"),
                hex::encode(hasher.finalize()),
            );
        }
    }
    Ok(hashes)
}

fn tool_binary_dirs(install_dir: &Path) -> [PathBuf; 2] {
    [
        install_dir.join("bin"),
        install_dir.join("node_modules").join(".bin"),
    ]
}

fn validate_tool_binary_containment(install_dir: &Path) -> Result<()> {
    let canonical_install = fs::canonicalize(install_dir).with_context(|| {
        format!(
            "Failed to resolve staged tool directory {}",
            install_dir.display()
        )
    })?;
    let is_venv = install_dir.join("pyvenv.cfg").is_file();
    for directory in tool_binary_dirs(install_dir) {
        if !crate::runtimes::common::is_runtime_payload_dir(&directory) {
            continue;
        }
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            if is_venv && is_venv_base_entry(install_dir, &path)? {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() && !metadata.is_symlink() {
                continue;
            }
            let target = fs::canonicalize(&path).with_context(|| {
                format!("Tool binary entry cannot be resolved: {}", path.display())
            })?;
            if !target.starts_with(&canonical_install) {
                anyhow::bail!(
                    "Refusing tool binary entry outside its installation: {} -> {}",
                    path.display(),
                    target.display()
                );
            }
        }
    }
    Ok(())
}

/// Construct a package-manager command with a minimal environment.
///
/// Package build and lifecycle scripts inherit their manager's environment.
/// Clearing it here prevents an untrusted package from reading ambient registry,
/// Git, SSH, cloud, and CI credentials. Private registries can opt out for one
/// exact manager/package pair through `OMG_TOOL_ALLOW_HOST_ENV`.
pub(crate) fn secured_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
    manager: &str,
    package: &str,
) -> Result<Command> {
    let allow_host_environment = host_environment_is_allowed(manager, package);

    let requested_program = Path::new(program.as_ref());
    let resolved_program = if requested_program.components().count() == 1 {
        which::which(requested_program).with_context(|| {
            format!(
                "Failed to resolve {manager} executable '{}'",
                requested_program.display()
            )
        })?
    } else {
        requested_program.to_path_buf()
    };
    let manager_bin = resolved_program
        .parent()
        .context("Package-manager executable has no parent directory")?;
    if let Ok(project_dir) = std::env::current_dir() {
        let is_project = [
            ".git",
            "package.json",
            "Cargo.toml",
            "pyproject.toml",
            "go.mod",
        ]
        .iter()
        .any(|marker| project_dir.join(marker).exists());
        if is_project
            && manager_bin.starts_with(&project_dir)
            && !manager_bin.starts_with(staging_dir)
        {
            anyhow::bail!(
                "Refusing project-local {manager} executable: {}",
                resolved_program.display()
            );
        }
    }
    let mut command = restricted_manager_command(&resolved_program, staging_dir)?;
    if allow_host_environment {
        restrict_manager_process(&mut command);
        return Ok(command);
    }
    #[cfg(unix)]
    command.current_dir("/");

    let home = staging_dir.join(".manager-home");
    let config = home.join("config");
    let cache = home.join("cache");
    let data = home.join("data");
    let temp = home.join("tmp");
    for directory in [&home, &config, &cache, &data, &temp] {
        fs::create_dir_all(directory)?;
    }

    command.env_clear();
    #[cfg(unix)]
    {
        let mut paths = vec![manager_bin.to_path_buf()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        command.env(
            "PATH",
            std::env::join_paths(paths).context("Manager executable path is not representable")?,
        );
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("PATH") {
        // Windows development builds need the discovered manager and its
        // runtime on PATH. Production OMG package installs run on Unix, where
        // the fixed root-controlled path above is enforced.
        command.env("PATH", path);
    }
    for variable in ["SystemRoot", "WINDIR", "PATHEXT"] {
        if let Some(value) = std::env::var_os(variable) {
            command.env(variable, value);
        }
    }
    command
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_DATA_HOME", &data)
        .env("TMPDIR", &temp)
        .env("TMP", &temp)
        .env("TEMP", &temp)
        .env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8");

    if manager == "cargo" {
        command
            .env("CARGO_HOME", home.join(".cargo"))
            .env("CARGO_NET_GIT_FETCH_WITH_CLI", "false")
            .env("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "sparse");
    }
    if manager == "pip" {
        #[cfg(unix)]
        command.env("PIP_CONFIG_FILE", "/dev/null");
        #[cfg(windows)]
        command.env("PIP_CONFIG_FILE", "NUL");
    }

    // A rustup-installed `cargo` is a proxy and still needs the existing
    // toolchain store. Cargo configuration remains isolated in the staged
    // HOME; only rustup's immutable toolchain location crosses the boundary.
    if manager == "cargo" {
        let rustup_home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .map(|home| home.join(".rustup"))
            });
        if let Some(rustup_home) = rustup_home.filter(|path| path.is_absolute()) {
            command.env("RUSTUP_HOME", rustup_home);
        }
    }

    restrict_manager_process(&mut command);
    Ok(command)
}

/// A resolved registry entry: `(manager, package, description)`.
type RegistryEntry = (&'static str, &'static str, &'static str);

/// Resolve a registered tool name to its `(manager, package, description)`.
///
/// Returns `Some(Err(_))` for a malformed source tag so callers can report the
/// bad entry explicitly instead of failing on an opaque split error.
fn find_registry_entry(tool: &str) -> Option<anyhow::Result<RegistryEntry>> {
    TOOL_REGISTRY
        .iter()
        .find(|(name, _, _, _)| *name == tool)
        .map(|(_, source, desc, _)| {
            let (manager, pkg) = source.split_once(':').ok_or_else(|| {
                anyhow::anyhow!("Invalid registry source '{source}' for tool '{tool}'")
            })?;
            Ok((manager, pkg, *desc))
        })
}

/// Whether `name` is base-environment plumbing of a Python virtualenv rather
/// than an installed tool's entry point (`python`, pip, activate variants).
fn is_venv_base_tool(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let name = name.strip_suffix(".exe").unwrap_or(name);
    name == "pip"
        || name == "pip3"
        || name.starts_with("pip3.")
        || name.starts_with("python")
        || name.starts_with("pydoc")
        || matches!(
            name,
            "activate" | "activate.csh" | "activate.fish" | "Activate.ps1"
        )
}

fn is_venv_base_entry(install_dir: &Path, path: &Path) -> Result<bool> {
    let Some(name) = path.file_name() else {
        return Ok(false);
    };
    if is_venv_base_tool(name) {
        return Ok(true);
    }
    if name != "𝜋thon" {
        return Ok(false);
    }
    // CPython 3.14's UTF-8 alias is interpreter plumbing only when it points
    // to (or is an exact contained copy of) this venv's recorded base Python.
    let mut config = String::new();
    fs::File::open(install_dir.join("pyvenv.cfg"))?
        .take(64 * 1024)
        .read_to_string(&mut config)?;
    let Some(base) = config.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "executable").then(|| PathBuf::from(value.trim()))
    }) else {
        return Ok(false);
    };
    let base = fs::canonicalize(base)?;
    let target = fs::canonicalize(path)?;
    if !fs::metadata(&base)?.is_file() || !fs::metadata(&target)?.is_file() {
        return Ok(false);
    }
    if target == base {
        return Ok(true);
    }
    if !target.starts_with(fs::canonicalize(install_dir)?) {
        return Ok(false);
    }
    let mut alias = fs::File::open(target)?;
    let mut python = fs::File::open(base)?;
    if alias.metadata()?.len() != python.metadata()?.len() {
        return Ok(false);
    }
    let mut alias_chunk = [0_u8; 8192];
    let mut python_chunk = [0_u8; 8192];
    loop {
        let length = alias.read(&mut alias_chunk)?;
        python.read_exact(&mut python_chunk[..length])?;
        if alias_chunk[..length] != python_chunk[..length] {
            return Ok(false);
        }
        if length == 0 {
            return Ok(true);
        }
    }
}

pub(crate) fn relocate_venv_entry_points(staging_dir: &Path, install_dir: &Path) -> Result<()> {
    use std::io::{Seek as _, Write as _};

    if !staging_dir.join("pyvenv.cfg").is_file() {
        return Ok(());
    }
    let old = staging_dir
        .to_str()
        .context("Non-UTF-8 venv staging path")?;
    let new = install_dir
        .to_str()
        .context("Non-UTF-8 venv install path")?;
    let old_interpreter = format!("{old}/bin/python");
    for entry in fs::read_dir(staging_dir.join("bin"))? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            continue;
        }
        let mut file = fs::File::open(&path)?;
        let mut prefix = Vec::new();
        (&mut file).take(4096).read_to_end(&mut prefix)?;
        // Only interpreter headers are relocation metadata. Never rewrite a
        // package's script body or binary content that mentions the old path.
        let header_len = prefix
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .nth(2)
            .map_or(prefix.len(), |(offset, _)| offset + 1);
        let Ok(header) = std::str::from_utf8(&prefix[..header_len]) else {
            continue;
        };
        let direct = header.starts_with(&format!("#!{old_interpreter}"));
        let trampoline = header.starts_with("#!/bin/sh\n'''exec' ")
            && header
                .lines()
                .nth(1)
                .is_some_and(|line| line.contains(&old_interpreter));
        if !direct && !trampoline {
            continue;
        }
        let first_line_end = header.find('\n').map_or(header.len(), |offset| offset + 1);
        let replace_end = if direct {
            first_line_end
        } else {
            first_line_end
                + header[first_line_end..]
                    .find('\n')
                    .map_or(header.len() - first_line_end, |offset| offset + 1)
        };
        let relocated = header[..replace_end].replace(old, new);
        let mut temp = tempfile::NamedTempFile::new_in(staging_dir.join("bin"))?;
        temp.write_all(relocated.as_bytes())?;
        file.seek(std::io::SeekFrom::Start(replace_end as u64))?;
        std::io::copy(&mut file, &mut temp)?;
        temp.as_file().set_permissions(metadata.permissions())?;
        temp.as_file().sync_all()?;
        temp.persist(&path)
            .with_context(|| format!("Relocate venv entry point {}", path.display()))?;
    }
    Ok(())
}

impl LocalCommandRunner for ToolCommands {
    async fn execute(&self, _ctx: &CliContext) -> Result<()> {
        match self {
            ToolCommands::Install { name } => install(name).await,
            ToolCommands::List => list(),
            ToolCommands::Remove { name } => remove(name).await,
            ToolCommands::Update { name } => update(name).await,
            ToolCommands::Search { query } => search(query),
            ToolCommands::Registry => registry(),
        }
    }
}

/// Tool registry - maps common tool names to their optimal installation source
/// Format: (name, source, description, category)
const TOOL_REGISTRY: &[(&str, &str, &str, &str)] = &[
    // System tools (pacman)
    (
        "ripgrep",
        "pacman:ripgrep",
        "Ultra-fast regex search tool",
        "search",
    ),
    ("rg", "pacman:ripgrep", "Alias for ripgrep", "search"),
    ("fd", "pacman:fd", "Fast find alternative", "search"),
    ("fzf", "pacman:fzf", "Fuzzy finder", "search"),
    ("jq", "pacman:jq", "JSON processor", "data"),
    ("yq", "pacman:yq", "YAML processor", "data"),
    ("bat", "pacman:bat", "Cat with syntax highlighting", "files"),
    ("eza", "pacman:eza", "Modern ls replacement", "files"),
    (
        "zoxide",
        "pacman:zoxide",
        "Smarter cd command",
        "navigation",
    ),
    ("delta", "pacman:git-delta", "Better git diffs", "git"),
    ("lazygit", "pacman:lazygit", "Terminal UI for git", "git"),
    (
        "htop",
        "pacman:htop",
        "Interactive process viewer",
        "system",
    ),
    ("btop", "pacman:btop", "Resource monitor", "system"),
    ("dust", "pacman:dust", "Disk usage analyzer", "system"),
    ("duf", "pacman:duf", "Disk usage/free utility", "system"),
    ("procs", "pacman:procs", "Modern ps replacement", "system"),
    (
        "hyperfine",
        "pacman:hyperfine",
        "Command benchmarking",
        "dev",
    ),
    ("tokei", "pacman:tokei", "Code statistics", "dev"),
    ("just", "pacman:just", "Command runner", "dev"),
    ("watchexec", "pacman:watchexec", "File watcher", "dev"),
    // Node.js tools (npm)
    ("tldr", "npm:tldr", "Simplified man pages", "docs"),
    ("serve", "npm:serve", "Static file server", "web"),
    (
        "http-server",
        "npm:http-server",
        "Simple HTTP server",
        "web",
    ),
    ("yarn", "npm:yarn", "Package manager", "node"),
    ("pnpm", "npm:pnpm", "Fast package manager", "node"),
    ("tsx", "npm:tsx", "TypeScript execute", "node"),
    ("nodemon", "npm:nodemon", "Node.js auto-restart", "node"),
    ("prettier", "npm:prettier", "Code formatter", "formatting"),
    ("eslint", "npm:eslint", "JavaScript linter", "linting"),
    (
        "typescript",
        "npm:typescript",
        "TypeScript compiler",
        "node",
    ),
    ("turbo", "npm:turbo", "Monorepo build system", "node"),
    ("vercel", "npm:vercel", "Vercel CLI", "deploy"),
    ("netlify-cli", "npm:netlify-cli", "Netlify CLI", "deploy"),
    (
        "wrangler",
        "npm:wrangler",
        "Cloudflare Workers CLI",
        "deploy",
    ),
    // Rust tools (cargo)
    (
        "cargo-watch",
        "cargo:cargo-watch",
        "Watch and rebuild",
        "rust",
    ),
    (
        "cargo-edit",
        "cargo:cargo-edit",
        "Cargo add/rm/upgrade",
        "rust",
    ),
    (
        "cargo-expand",
        "cargo:cargo-expand",
        "Macro expansion",
        "rust",
    ),
    (
        "cargo-nextest",
        "cargo:cargo-nextest",
        "Fast test runner",
        "rust",
    ),
    (
        "cargo-audit",
        "cargo:cargo-audit",
        "Security audits",
        "rust",
    ),
    (
        "cargo-outdated",
        "cargo:cargo-outdated",
        "Check outdated deps",
        "rust",
    ),
    ("diesel", "cargo:diesel_cli", "Diesel ORM CLI", "rust"),
    ("sqlx", "cargo:sqlx-cli", "SQLx CLI", "rust"),
    ("bacon", "cargo:bacon", "Background code checker", "rust"),
    (
        "sccache",
        "cargo:sccache",
        "Shared compilation cache",
        "rust",
    ),
    // Python tools (pip)
    ("yt-dlp", "pip:yt-dlp", "Video downloader", "media"),
    ("glances", "pip:glances", "System monitor", "system"),
    ("httpie", "pip:httpie", "HTTP client", "web"),
    ("black", "pip:black", "Python formatter", "python"),
    ("ruff", "pip:ruff", "Fast Python linter", "python"),
    ("mypy", "pip:mypy", "Python type checker", "python"),
    ("poetry", "pip:poetry", "Python packaging", "python"),
    ("pipx", "pip:pipx", "Install Python apps", "python"),
    ("rich-cli", "pip:rich-cli", "Rich text in terminal", "cli"),
    // Go tools
    (
        "hey",
        "go:github.com/rakyll/hey",
        "HTTP load generator",
        "web",
    ),
    (
        "dive",
        "go:github.com/wagoodman/dive",
        "Docker image explorer",
        "docker",
    ),
    (
        "lazydocker",
        "go:github.com/jesseduffield/lazydocker",
        "Docker TUI",
        "docker",
    ),
    (
        "glow",
        "go:github.com/charmbracelet/glow",
        "Markdown renderer",
        "docs",
    ),
    ("air", "go:github.com/cosmtrek/air", "Go live reload", "go"),
    (
        "golangci-lint",
        "go:github.com/golangci/golangci-lint/cmd/golangci-lint",
        "Go linter",
        "go",
    ),
];

#[must_use]
pub fn registry_tool_names() -> Vec<String> {
    TOOL_REGISTRY
        .iter()
        .map(|(name, _, _, _)| (*name).to_string())
        .collect()
}

pub fn installed_tool_names() -> Result<Vec<String>> {
    let (tools_dir, _bin_dir) = get_dirs();
    installed_tool_names_in(&tools_dir)
}

const MANAGED_SOURCES: [&str; 5] = ["cargo", "npm", "pip", "go", "gem"];

fn installed_tool_names_in(tools_dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut legacy_registry_paths = std::collections::HashSet::new();

    for (name, _, _, _) in TOOL_REGISTRY {
        let Some(entry) = find_registry_entry(name) else {
            continue;
        };
        let (manager, package, _) = entry?;
        if manager == "pacman" {
            continue;
        }
        let current = tools_dir.join(manager).join(name);
        let legacy = tools_dir.join(manager).join(package);
        if current.is_dir() || legacy.is_dir() {
            names.push((*name).to_string());
        }
        if current != legacy {
            legacy_registry_paths.insert(legacy);
        }
    }

    for manager in MANAGED_SOURCES {
        let manager_dir = tools_dir.join(manager);
        let entries = match fs::read_dir(&manager_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to list managed tools in {}", manager_dir.display())
                });
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| {
                format!(
                    "Failed to read managed tool entry in {}",
                    manager_dir.display()
                )
            })?;
            let path = entry.path();
            // Hidden siblings (.name.staging-*, .name.backup-*) are transient
            // install-swap directories, never installed tools.
            let hidden = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.'));
            if hidden || legacy_registry_paths.contains(&path) || !looks_like_tool_install(&path) {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }

    names.sort();
    names.dedup();
    Ok(names)
}

fn looks_like_tool_install(path: &Path) -> bool {
    path.is_dir()
        && (path.join("bin").is_dir()
            || path.join("node_modules/.bin").is_dir()
            || path.join("pyvenv.cfg").is_file())
}

/// Unique suffix for transient staging/backup install directories.
fn unique_install_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!("{}-{nanos}", std::process::id())
}

/// Spawn configuration for a package-manager command.
///
/// cargo and npm discover configuration by walking up from the current
/// working directory, so running an install from inside a project would let
/// that project's `.cargo/config.toml` or `.npmrc` inject build settings,
/// source replacements, and environment into a tool build executed with the
/// user's trust. Commands are therefore always rooted at the isolated
/// staging directory, never at (or below) the user's project.
fn manager_command(program: impl AsRef<std::ffi::OsStr>, staging_dir: impl AsRef<Path>) -> Command {
    let mut command = Command::new(program);
    command.current_dir(staging_dir);
    command
}

/// Base directories
fn get_dirs() -> (PathBuf, PathBuf) {
    let data_dir = crate::core::paths::data_dir();
    let tools_dir = data_dir.join("tools");
    let bin_dir = data_dir.join("bin"); // This should be in PATH via omg hook
    (tools_dir, bin_dir)
}

pub async fn install(name: &str) -> Result<()> {
    #[derive(Clone, Copy)]
    enum Source {
        System,
        Cargo,
        Npm,
        Pip,
        Go,
    }

    if let Some(request) = name.strip_prefix("gem:") {
        return gem::install_request(
            request,
            get_dirs(),
            std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new()),
            crate::runtimes::security::RuntimeSecurity::default(),
        )
        .await;
    }

    // SECURITY: Validate tool name
    crate::core::security::validate_package_name(name)?;

    println!(
        "{} Installing tool '{}'...",
        style::header("OMG Tool"),
        style::package(name)
    );

    let (tools_dir, bin_dir) = get_dirs();
    crate::core::paths::create_private_data_directory(&tools_dir)?;
    crate::core::paths::create_private_data_directory(&bin_dir)?;

    // 1. Check Registry
    if let Some(resolved) = find_registry_entry(name) {
        let (manager, pkg, desc) = resolved?;
        println!(
            "{} Found in registry: {} ({})",
            style::success("✓"),
            style::package(pkg),
            style::info(manager)
        );
        println!("  {} {}", style::dim("→"), desc);
        return install_managed(manager, pkg, name, &tools_dir, &bin_dir).await;
    }

    // 2. Interactive Fallback
    // In test mode or non-interactive terminals, fail immediately
    if !user_attended() || crate::core::paths::test_mode() {
        anyhow::bail!(
            "Tool '{name}' not in registry. Re-run in an interactive shell to choose a source.\n\
             Available sources: Pacman, Cargo, NPM, Pip, Go\n\
             Example: omg install {name}  # for system installation"
        );
    }
    let choices = [
        ("Pacman (System)", Source::System),
        ("Cargo (Isolated)", Source::Cargo),
        ("NPM (Isolated)", Source::Npm),
        ("Pip (Isolated)", Source::Pip),
        ("Go (Isolated)", Source::Go),
    ];
    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(format!("Tool '{name}' not in registry. Source?"))
        .default(0)
        .items(choices.map(|(label, _)| label))
        .interact()?;

    match choices[selection].1 {
        Source::System => {
            crate::cli::packages::install(&[name.to_string()], false, false, false).await
        }
        Source::Cargo => install_managed("cargo", name, name, &tools_dir, &bin_dir).await,
        Source::Npm => {
            let spec = crate::core::security::npm::NpmSpec::parse(name)?;
            let install_name = spec.name.replace('/', "__");
            install_managed("npm", name, &install_name, &tools_dir, &bin_dir).await
        }
        Source::Pip => install_managed("pip", name, name, &tools_dir, &bin_dir).await,
        Source::Go => {
            let install_name = go_storage_key(name)?;
            install_managed("go", name, &install_name, &tools_dir, &bin_dir).await
        }
    }
}

fn go_storage_key(pkg: &str) -> Result<String> {
    let module = pkg.rsplit_once('@').map_or(pkg, |(path, _)| path);
    let key = module.replace('/', "__");
    crate::core::security::validate_package_name(&key)?;
    Ok(key)
}

// Admit at most one managed installation per process, including workers whose
// async caller has been dropped. Waiting callers do not consume blocking threads.
static MANAGED_INSTALL_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn install_managed(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
) -> Result<()> {
    install_managed_with_advisories(
        manager,
        pkg,
        install_name,
        tools_dir,
        bin_dir,
        std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new()),
        crate::runtimes::security::RuntimeSecurity::default(),
    )
    .await
}

async fn install_managed_with_advisories(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
    advisories: std::sync::Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    runtime_security: crate::runtimes::security::RuntimeSecurity,
) -> Result<()> {
    crate::core::security::validate_package_name(install_name)?;
    validate_managed_package(manager, pkg)?;
    let permit = MANAGED_INSTALL_PERMITS
        .acquire()
        .await
        .context("Managed installation admission closed")?;
    // Keep storage flat and keyed by the user-facing registry name. Package
    // identifiers such as Go module paths are installer inputs, not paths.
    let install_dir = tools_dir.join(manager).join(install_name);
    let has_previous_install = match tokio::fs::symlink_metadata(&install_dir).await {
        Ok(metadata) if metadata.is_dir() => true,
        Ok(_) => {
            anyhow::bail!(
                "Refusing to replace non-directory tool path: {}",
                install_dir.display()
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect existing tool path {}",
                    install_dir.display()
                )
            });
        }
    };

    if manager == "pacman" {
        // Pacman installs globally, breaks isolation pattern but is preferred for OS tools
        // We just delegate and return
        return crate::cli::packages::install(&[pkg.to_string()], false, false, false).await;
    }

    let manager = manager.to_owned();
    let pkg = pkg.to_owned();
    let install_name = install_name.to_owned();
    let tools_dir = tools_dir.to_path_buf();
    let bin_dir = bin_dir.to_path_buf();
    // A started blocking task cannot be aborted. Keep the complete transaction
    // and its permit in the worker: caller cancellation must not orphan a child,
    // remove its staging tree early, or interrupt verification/rollback.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let outcome = install_managed_blocking(
            &manager,
            &pkg,
            &install_name,
            &tools_dir,
            &bin_dir,
            has_previous_install,
            &advisories,
            &runtime_security,
        );
        if let Err(error) = &outcome {
            tracing::warn!(%manager, %pkg, %error, "managed tool installation failed");
        }
        outcome
    })
    .await
    .context("Managed tool installation worker failed")?
}

struct StagingDirGuard(Option<PathBuf>);

impl StagingDirGuard {
    const fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && let Err(error) = fs::remove_dir_all(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(path = %path.display(), %error, "Failed to clean up tool staging directory");
        }
    }
}

fn install_managed_blocking(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
    has_previous_install: bool,
    advisories: &std::sync::Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    runtime_security: &crate::runtimes::security::RuntimeSecurity,
) -> Result<()> {
    let install_dir = tools_dir.join(manager).join(install_name);
    let safe_pkg = style::sanitize_terminal_text(pkg);
    for variable in active_security_overrides(manager, pkg) {
        eprintln!(
            "{} {variable} weakens install security for {manager}:{safe_pkg}",
            style::warning("Security override:")
        );
    }

    // Stage the new version in a hidden sibling directory so a failed install
    // never destroys the previously working tool (W4-A-01): the old install is
    // only replaced after the package manager has succeeded.
    let staging_dir = tools_dir.join(manager).join(format!(
        ".{install_name}.staging-{}",
        unique_install_suffix()
    ));
    fs::create_dir_all(&staging_dir)?;
    let mut staging_guard = StagingDirGuard::new(staging_dir.clone());

    let pb = style::spinner(&format!("Installing {safe_pkg} via {manager}..."));

    // The closure keeps `?`/`bail!` exits inside `outcome` so the staging
    // directory is always cleaned up on failure.
    let mut npm_admission = None;
    let mut tool_admission: Option<Box<dyn crate::runtimes::package_manager::ReviewedTool>> = None;
    let mut run_install = || -> Result<()> {
        match manager {
            "npm" => {
                npm_admission = Some(install_reviewed_npm(
                    pkg,
                    &staging_dir,
                    &install_dir,
                    tools_dir,
                    advisories.as_ref(),
                    runtime_security,
                )?);
            }
            "gem" => {
                tool_admission = Some(gem::install(
                    pkg,
                    &staging_dir,
                    tools_dir,
                    runtime_security,
                    advisories.as_ref(),
                )?);
            }
            "cargo" | "go" | "pip" => {
                let install = match manager {
                    "cargo" => crate::runtimes::cargo_tool::install_reviewed,
                    "go" => crate::runtimes::go_tool::install_reviewed,
                    _ => crate::runtimes::pip_tool::install_reviewed,
                };
                tool_admission = Some(install(
                    pkg,
                    &staging_dir,
                    &install_dir,
                    tools_dir,
                    std::sync::Arc::clone(advisories),
                    runtime_security,
                )?);
            }
            _ => anyhow::bail!(
                "Unknown package manager '{manager}'. Supported: npm, cargo, pip, go, gem, pacman"
            ),
        }
        if let Some(admission) = &npm_admission {
            admission.verify(&staging_dir)?;
        }
        if let Some(admission) = &tool_admission {
            admission.verify(&staging_dir)?;
        }
        Ok(())
    };
    let outcome: Result<()> = run_install();

    if let Err(error) = outcome {
        pb.finish_and_clear();
        return Err(error);
    }
    if let Err(error) = validate_tool_binary_containment(&staging_dir) {
        pb.finish_and_clear();
        return Err(error);
    }
    if manager != "pip"
        && let Err(error) = relocate_venv_entry_points(&staging_dir, &install_dir)
    {
        pb.finish_and_clear();
        return Err(error);
    }
    if tool_admission.is_none()
        && let Err(error) = write_security_receipt(&staging_dir, manager, pkg)
    {
        pb.finish_and_clear();
        return Err(error);
    }

    promote_and_activate_managed_tool(
        tools_dir,
        manager,
        install_name,
        &install_dir,
        &staging_dir,
        bin_dir,
        has_previous_install,
        &mut staging_guard,
        &pb,
        || {
            // LINKING PHASE
            // PEP 405: a venv is identified by a pyvenv.cfg marker next to bin/.
            // Base interpreter files (python, pip, activate) in a venv are environment
            // plumbing, not the installed tool's entry points, so don't link them into
            // the shared bin dir where they would shadow system Python/pip.
            // https://peps.python.org/pep-0405/
            let is_venv = install_dir.join("pyvenv.cfg").is_file();
            npm_admission
                .as_ref()
                .map_or(Ok(()), |admission| admission.verify(&install_dir))
                .and_then(|()| {
                    tool_admission
                        .as_ref()
                        .map_or(Ok(()), |admission| admission.verify(&install_dir))
                })
                .and_then(|()| {
                    let linked = link_binaries(&install_dir, bin_dir, is_venv)?;
                    anyhow::ensure!(
                        linked > 0 || !matches!(manager, "go" | "cargo"),
                        "{manager} produced no executable commands for '{install_name}'"
                    );
                    Ok(())
                })
        },
    )
}

#[expect(clippy::too_many_arguments)] // Transaction boundary shares install paths, guard, progress bar, and activation closure
fn promote_and_activate_managed_tool(
    tools_dir: &Path,
    manager: &str,
    install_name: &str,
    install_dir: &Path,
    staging_dir: &Path,
    bin_dir: &Path,
    has_previous_install: bool,
    staging_guard: &mut StagingDirGuard,
    pb: &indicatif::ProgressBar,
    activate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Keep the backup until shared-bin activation also succeeds. Directory
    // promotion and command linking are one logical transaction.
    let mut backup_dir = None;
    if has_previous_install {
        let backup = tools_dir.join(manager).join(format!(
            ".{install_name}.backup-{}",
            unique_install_suffix()
        ));
        if let Err(error) = promote_staged_install_with(
            install_dir,
            staging_dir,
            &backup,
            install_name,
            |from, to| fs::rename(from, to),
        ) {
            pb.finish_and_clear();
            return Err(error);
        }
        staging_guard.disarm();
        backup_dir = Some(backup);
    } else if let Err(error) = fs::rename(staging_dir, install_dir) {
        pb.finish_and_clear();
        return Err(error)
            .with_context(|| format!("Failed to promote staged install of '{install_name}'"));
    } else {
        staging_guard.disarm();
    }

    pb.finish_and_clear();
    if let Err(error) = activate() {
        let failed_dir = tools_dir.join(manager).join(format!(
            ".{install_name}.failed-{}",
            unique_install_suffix()
        ));
        fs::rename(install_dir, &failed_dir)
            .context("Managed tool activation failed and rollback could not move it aside")?;
        let _failed_guard = StagingDirGuard::new(failed_dir);
        if let Some(backup) = &backup_dir {
            return restore_backup_after_activation_failure(backup, install_dir, bin_dir, error);
        }
        cleanup_broken_managed_links(bin_dir, install_dir)?;
        return Err(error).context("Failed to activate managed tool");
    }
    cleanup_broken_managed_links(bin_dir, install_dir)?;
    if let Some(backup) = backup_dir
        && let Err(error) = fs::remove_dir_all(&backup)
    {
        tracing::warn!(path = %backup.display(), %error, "failed to remove previous tool backup");
    }

    println!("  {} Installation successful", style::success("✓"));
    Ok(())
}

fn promote_staged_install_with(
    install_dir: &Path,
    staging_dir: &Path,
    backup: &Path,
    install_name: &str,
    mut rename: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    if let Err(error) = rename(install_dir, backup) {
        return Err(error)
            .with_context(|| format!("Failed to move previous install of '{install_name}' aside"));
    }
    if let Err(error) = rename(staging_dir, install_dir) {
        if let Err(rollback_err) = rename(backup, install_dir) {
            return Err(error).with_context(|| {
                format!(
                    "Failed to promote staged install of '{install_name}' and failed to restore previous version from '{}': {rollback_err}",
                    backup.display()
                )
            });
        }
        return Err(error)
            .with_context(|| format!("Failed to promote staged install of '{install_name}'"));
    }
    Ok(())
}

fn restore_backup_after_activation_failure(
    backup: &Path,
    install_dir: &Path,
    bin_dir: &Path,
    error: anyhow::Error,
) -> Result<()> {
    fs::rename(backup, install_dir).with_context(|| {
        format!(
            "Managed tool activation failed and the previous version could not be restored from '{}'",
            backup.display()
        )
    })?;
    cleanup_broken_managed_links(bin_dir, install_dir)?;
    let previous_is_venv = install_dir.join("pyvenv.cfg").is_file();
    if let Err(relink_err) = link_binaries(install_dir, bin_dir, previous_is_venv) {
        return Err(error).with_context(|| {
            format!(
                "Failed to activate managed tool; previous directory restored, but re-linking binaries failed: {relink_err:#}"
            )
        });
    }
    Err(error).context("Failed to activate managed tool; previous version restored")
}

/// Whether an existing shared-bin entry may be replaced by a new link.
///
/// The shared bin directory is exposed on PATH via the omg shell hook, so a
/// tool install must never replace commands it does not own: only symlinks
/// that point back into this package's install directory are ours to swap.
/// Regular files (the user's own scripts or real system-style installs) and
/// links into other locations are left untouched.
fn is_managed_link(dest: &Path, install_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::symlink_metadata(dest).is_ok_and(|metadata| {
            metadata.is_symlink()
                && fs::read_link(dest).is_ok_and(|target| {
                    target.strip_prefix(install_dir).is_ok_and(|relative| {
                        relative.components().next().is_some()
                            && relative
                                .components()
                                .all(|part| matches!(part, std::path::Component::Normal(_)))
                    })
                })
        })
    }
    #[cfg(not(unix))]
    {
        // Non-Unix installs copy files instead of symlinking; without a link
        // target there is no ownership proof, so existing entries are never
        // replaced and installs of a colliding name fail loudly below.
        !dest.exists()
    }
}

fn cleanup_broken_managed_links(bin_dir: &Path, install_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Ok(entries) = fs::read_dir(bin_dir) {
        for entry in entries {
            let path = entry?.path();
            if is_managed_link(&path, install_dir) && !path.exists() {
                fs::remove_file(path)?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (bin_dir, install_dir);
    Ok(())
}

fn link_binaries(install_dir: &Path, bin_dir: &Path, skip_venv_base_tools: bool) -> Result<usize> {
    println!("  {} Linking binaries...", style::dim("→"));

    // Find binaries in standard locations within the isolated install dir
    // Standard locations: /bin, /node_modules/.bin (npm)

    let search_dirs = tool_binary_dirs(install_dir);
    let canonical_install = fs::canonicalize(install_dir)?;

    let mut linked = 0;
    let mut collided = 0usize;

    for dir in search_dirs {
        if !crate::runtimes::common::is_runtime_payload_dir(&dir) {
            continue;
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.is_file() {
                let Some(filename) = path.file_name() else {
                    continue;
                };
                if skip_venv_base_tools && is_venv_base_entry(install_dir, &path)? {
                    continue;
                }
                let target = fs::canonicalize(&path)?;
                if !target.starts_with(&canonical_install) {
                    anyhow::bail!(
                        "Refusing tool binary entry outside its installation: {} -> {}",
                        path.display(),
                        target.display()
                    );
                }
                // Check if executable (heuristic)
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = path.metadata()
                        && meta.permissions().mode() & 0o111 == 0
                    {
                        continue; // Not executable
                    }
                }

                let dest = bin_dir.join(filename);

                let safe_filename = style::sanitize_terminal_text(&filename.to_string_lossy());
                // Remove existing link only if it is one of ours
                if dest.symlink_metadata().is_ok() {
                    if !is_managed_link(&dest, install_dir) {
                        println!(
                            "    {} Refusing to replace existing command {} (not owned by this tool)",
                            style::warning("⚠"),
                            safe_filename
                        );
                        collided += 1;
                        continue;
                    }
                    fs::remove_file(&dest)?;
                }

                // Create symlink on Unix, copy on Windows
                #[cfg(unix)]
                symlink(&path, &dest).context("Failed to symlink binary")?;
                #[cfg(not(unix))]
                std::fs::copy(&path, &dest).context("Failed to copy binary")?;

                // If the tool name matches the binary name, or if we requested a specific tool, print it
                println!("    {} Linked {safe_filename}", style::success("+"));
                linked += 1;
            }
        }
    }

    if linked == 0 && collided > 0 {
        anyhow::bail!(
            "No binaries could be linked for tool in {} (all command names collided or no executables found)",
            install_dir.display()
        );
    }
    println!(
        "  {} {} binaries available in {}",
        style::success("✓"),
        linked,
        style::info(&style::sanitize_terminal_text(&bin_dir.to_string_lossy()))
    );

    Ok(linked)
}

pub fn list() -> Result<()> {
    let (_, bin_dir) = get_dirs();
    if !crate::runtimes::common::is_runtime_payload_dir(&bin_dir) {
        println!("{}", style::dim("No tools installed via omg tool."));
        return Ok(());
    }

    println!("{} Installed Tools:", style::header("OMG"));

    for entry in fs::read_dir(bin_dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Ok(target) = fs::read_link(&path) {
            let safe_name = style::sanitize_terminal_text(
                &path
                    .file_name()
                    .map(|f| f.to_string_lossy())
                    .unwrap_or_default(),
            );
            let safe_target = style::sanitize_terminal_text(&target.to_string_lossy());
            println!(
                "  {} {} -> {}",
                style::package(&safe_name),
                style::arrow("points to"),
                style::dim(&safe_target)
            );
        }
    }
    Ok(())
}

pub async fn remove(name: &str) -> Result<()> {
    let (tools_dir, bin_dir) = get_dirs();
    remove_in(name, &tools_dir, &bin_dir).await
}

async fn remove_in(name: &str, tools_dir: &Path, bin_dir: &Path) -> Result<()> {
    crate::core::security::validate_package_name(name)?;

    let mut candidates = Vec::new();
    let registry = installed_registry_entry(tools_dir, name)?;
    if let Some((manager, package, _)) = registry {
        if manager == "pacman" {
            return crate::cli::packages::remove(&[package.to_string()], false, false, false).await;
        }
        candidates.push((manager, tools_dir.join(manager).join(name)));
        let legacy = tools_dir.join(manager).join(package);
        if legacy != candidates[0].1 {
            candidates.push((manager, legacy));
        }
    } else {
        candidates.extend(
            MANAGED_SOURCES
                .into_iter()
                .map(|manager| (manager, tools_dir.join(manager).join(name))),
        );
        if name.contains('/') {
            candidates.push(("npm", tools_dir.join("npm").join(name.replace('/', "__"))));
        }
    }

    let existing: Vec<(&str, PathBuf)> = candidates
        .into_iter()
        .filter(|(_, install_path)| crate::runtimes::common::is_runtime_payload_dir(install_path))
        .collect();

    anyhow::ensure!(
        !existing.is_empty(),
        "Tool '{name}' not found in managed storage"
    );
    if registry.is_none() && existing.len() > 1 {
        let managers: Vec<&str> = existing.iter().map(|(m, _)| *m).collect();
        anyhow::bail!(
            "Ambiguous tool '{name}' found across multiple managers ({}); refusing to delete all",
            managers.join(", ")
        );
    }

    let safe_name = style::sanitize_terminal_text(name);
    let mut removed_installs = Vec::new();
    for (manager, install_path) in existing {
        println!(
            "{} Removing {} from {}...",
            style::header("OMG"),
            safe_name,
            manager
        );
        fs::remove_dir_all(&install_path)?;
        removed_installs.push(install_path);
    }

    // Cleanup symlinks (broken links)
    println!("  {} Cleaning symlinks...", style::dim("→"));
    match fs::read_dir(bin_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry?.path();
                if let Ok(target) = fs::read_link(&path) {
                    let target = if target.is_absolute() {
                        target
                    } else {
                        bin_dir.join(target)
                    };
                    let mut normalized = PathBuf::new();
                    for component in target.components() {
                        if component == std::path::Component::ParentDir {
                            normalized.pop();
                        } else if component != std::path::Component::CurDir {
                            normalized.push(component.as_os_str());
                        }
                    }
                    if !removed_installs.iter().any(|install| {
                        normalized
                            .strip_prefix(install)
                            .is_ok_and(|relative| relative.components().next().is_some())
                    }) || path.exists()
                    {
                        continue;
                    }
                    fs::remove_file(&path)?;
                    println!(
                        "    {} Removed link {}",
                        style::error("-"),
                        style::sanitize_terminal_text(
                            &path
                                .file_name()
                                .map(|f| f.to_string_lossy())
                                .unwrap_or_default()
                        )
                    );
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect tool links in {}", bin_dir.display()));
        }
    }

    println!("\n{}", style::success("Removal complete"));
    Ok(())
}

// Explicit gem installs can share a name with a registry alias. Never turn a
// local tool update or removal into a system package operation in that case.
fn installed_registry_entry(tools_dir: &Path, name: &str) -> Result<Option<RegistryEntry>> {
    let registry = find_registry_entry(name).transpose()?;
    let mut installed = None;
    for manager in MANAGED_SOURCES {
        let directory = tools_dir.join(manager);
        let current = directory.join(name);
        let legacy = registry.is_some_and(|(source, package, _)| {
            source == manager && package != name && directory.join(package).is_dir()
        });
        if current.try_exists()? || legacy {
            anyhow::ensure!(
                installed.is_none(),
                "Ambiguous tool '{name}' found across multiple managers"
            );
            installed = Some(manager);
        }
    }
    Ok(registry.filter(|(source, _, _)| installed.is_none_or(|manager| manager == *source)))
}

fn update_source(tools_dir: &Path, name: &str) -> Result<Option<(String, String)>> {
    if let Some((manager, package, _)) = installed_registry_entry(tools_dir, name)? {
        return Ok(Some((manager.to_string(), package.to_string())));
    }
    for manager in MANAGED_SOURCES {
        let receipt_path = tools_dir
            .join(manager)
            .join(name)
            .join(".omg-security-receipt.json");
        let bytes = match fs::read(&receipt_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to read tool receipt for '{name}' at {}",
                        receipt_path.display()
                    )
                });
            }
        };
        let receipt: serde_json::Value = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "Failed to parse tool receipt for '{name}' at {}",
                receipt_path.display()
            )
        })?;
        let recorded_manager = receipt["manager"]
            .as_str()
            .filter(|m| *m == manager)
            .ok_or_else(|| {
                anyhow::anyhow!("Tool receipt for '{name}' has mismatched or missing manager field")
            })?;
        let recorded_package = receipt["package"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Tool receipt for '{name}' is missing package field"))?;
        if manager == "gem" {
            anyhow::ensure!(
                gem::parse_request(recorded_package)?.0 == name,
                "Gem receipt for '{name}' has a mismatched package name"
            );
        }
        return Ok(Some((
            recorded_manager.to_string(),
            recorded_package.to_string(),
        )));
    }
    Ok(None)
}

/// Update an installed tool to latest version
pub async fn update(name: &str) -> Result<()> {
    let (tools_dir, bin_dir) = get_dirs();
    update_in_dirs(name, &tools_dir, &bin_dir, run_install_managed).await
}

async fn run_install_managed(
    manager: String,
    pkg: String,
    tool: String,
    tools_dir: PathBuf,
    bin_dir: PathBuf,
) -> Result<()> {
    install_managed(&manager, &pkg, &tool, &tools_dir, &bin_dir).await
}

async fn update_in_dirs<F, Fut>(
    name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
    installer: F,
) -> Result<()>
where
    F: Fn(String, String, String, PathBuf, PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    // SECURITY: Validate tool name (or 'all')
    if name != "all" {
        crate::core::security::validate_package_name(name)?;
    }

    if name == "all" {
        println!("{} Updating all tools...\n", style::header("OMG Tool"));
        let installed = installed_tool_names_in(tools_dir)?;
        if installed.is_empty() {
            println!("{}", style::dim("No tools installed."));
            return Ok(());
        }
        let mut failed = Vec::new();
        for tool in installed {
            let safe_tool = style::sanitize_terminal_text(&tool);
            println!(
                "\n{} Updating {}...",
                style::dim("→"),
                style::package(&safe_tool)
            );
            match update_source(tools_dir, &tool) {
                Ok(Some((manager, pkg))) => {
                    if let Err(error) = installer(
                        manager,
                        pkg,
                        tool.clone(),
                        tools_dir.to_path_buf(),
                        bin_dir.to_path_buf(),
                    )
                    .await
                    {
                        println!(
                            "  {}",
                            style::error(&format!(
                                "Failed to update {safe_tool}: {}",
                                style::sanitize_terminal_text(&error.to_string())
                            ))
                        );
                        failed.push(tool);
                    }
                }
                Ok(None) => {
                    println!(
                        "  {}",
                        style::error(&format!(
                            "{safe_tool} is not in the tool registry and has no recorded custom install receipt; automatic upgrade is not supported"
                        ))
                    );
                    failed.push(tool);
                }
                Err(error) => {
                    println!(
                        "  {}",
                        style::error(&style::sanitize_terminal_text(&error.to_string()))
                    );
                    failed.push(tool);
                }
            }
        }
        if failed.is_empty() {
            println!("\n{}", style::success("All tools updated!"));
            return Ok(());
        }
        anyhow::bail!(
            "Failed to update {} tool(s): {}",
            failed.len(),
            failed.join(", ")
        );
    }

    println!(
        "{} Updating tool '{}'...",
        style::header("OMG Tool"),
        style::package(&style::sanitize_terminal_text(name))
    );

    match update_source(tools_dir, name)? {
        Some((manager, pkg)) => {
            installer(
                manager,
                pkg,
                name.to_string(),
                tools_dir.to_path_buf(),
                bin_dir.to_path_buf(),
            )
            .await?;
            println!("\n{}", style::success("Update complete!"));
        }
        None => {
            anyhow::bail!(
                "Tool '{name}' is not in the registry and has no recorded custom install receipt; automatic upgrade is not supported."
            );
        }
    }

    Ok(())
}

/// Search for tools in the registry
pub fn search(query: &str) -> Result<()> {
    // SECURITY: Validate search query
    if query.len() > 100 {
        anyhow::bail!("Search query too long");
    }

    println!(
        "{} Searching for '{}'...\n",
        style::header("OMG Tool"),
        style::sanitize_terminal_text(query)
    );

    let query_lower = query.to_lowercase();
    let matches: Vec<_> = TOOL_REGISTRY
        .iter()
        .filter(|(name, _, desc, category)| {
            name.to_lowercase().contains(&query_lower)
                || desc.to_lowercase().contains(&query_lower)
                || category.to_lowercase().contains(&query_lower)
        })
        .collect();

    if matches.is_empty() {
        println!("{}", style::dim("No tools found matching your query."));
        println!("\nTry: omg tool registry  # to see all available tools");
        return Ok(());
    }

    println!("  Found {} tools:\n", matches.len());
    for (name, source, desc, category) in matches {
        let manager = source.split(':').next().unwrap_or("unknown");
        println!(
            "  {} {} {}",
            style::package(name),
            style::dim(&format!("[{category}]")),
            style::dim(&format!("via {manager}"))
        );
        println!("    {desc}\n");
    }

    println!("Install with: omg tool install <name>");
    Ok(())
}

/// Show all available tools in the registry
pub fn registry() -> Result<()> {
    println!("{} Tool Registry\n", style::header("OMG"));

    // Group by category
    let mut categories: std::collections::HashMap<&str, Vec<(&str, &str, &str)>> =
        std::collections::HashMap::new();

    for (name, source, desc, category) in TOOL_REGISTRY {
        categories
            .entry(*category)
            .or_default()
            .push((*name, *source, *desc));
    }

    let mut sorted_cats: Vec<_> = categories.keys().collect();
    sorted_cats.sort();

    for category in sorted_cats {
        let tools = &categories[category];
        println!(
            "  {} {}",
            style::info(&format!("[{category}]")),
            style::dim(&format!("({} tools)", tools.len()))
        );
        for (name, source, desc) in tools {
            let manager = source.split(':').next().unwrap_or("?");
            println!(
                "    {} {} - {}",
                style::package(name),
                style::dim(&format!("({manager})")),
                desc
            );
        }
        println!();
    }

    println!("Total: {} tools available", TOOL_REGISTRY.len());
    println!("\nInstall with: omg tool install <name>");
    Ok(())
}

#[cfg(test)]
mod tests {
    use self::install_managed_fixture as install_managed;
    use super::*;

    #[test]
    fn gem_update_never_switches_to_a_system_alias_or_another_gem() -> Result<()> {
        let tools = tempfile::tempdir()?;
        let install = tools.path().join("gem/rg");
        fs::create_dir_all(install.join("bin"))?;
        let receipt = install.join(".omg-security-receipt.json");
        assert!(installed_registry_entry(tools.path(), "rg")?.is_none());
        assert!(update_source(tools.path(), "rg")?.is_none());
        fs::write(&receipt, r#"{"manager":"gem","package":"rg@1.0"}"#)?;
        assert_eq!(
            update_source(tools.path(), "rg")?,
            Some(("gem".into(), "rg@1.0".into()))
        );
        fs::write(&receipt, r#"{"manager":"gem","package":"other@1.0"}"#)?;
        assert!(update_source(tools.path(), "rg").is_err());
        fs::create_dir_all(tools.path().join("npm/rg/bin"))?;
        assert!(installed_registry_entry(tools.path(), "rg").is_err());
        Ok(())
    }

    #[test]
    fn gem_update_preserves_the_exact_receipt_version() {
        let tools = tempfile::tempdir().expect("tempdir");
        let install = tools.path().join("gem/fixture-gem");
        fs::create_dir_all(install.join("bin")).expect("gem bin");
        fs::write(
            install.join(".omg-security-receipt.json"),
            r#"{"manager":"gem","package":"fixture-gem@1.2.3"}"#,
        )
        .expect("write receipt");
        assert_eq!(
            installed_tool_names_in(tools.path()).expect("installed names"),
            ["fixture-gem"]
        );
        assert_eq!(
            update_source(tools.path(), "fixture-gem").expect("update source"),
            Some(("gem".into(), "fixture-gem@1.2.3".into()))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn removing_one_tool_preserves_unrelated_and_relative_user_links() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::removing_one_tool_preserves_unrelated_and_relative_user_links",
        ) {
            return;
        }
        let directory = tempfile::tempdir().expect("private fixture directory");
        let data = directory.path().join("data");
        let install = data.join("tools/cargo/private-fixture");
        let bin = data.join("bin");
        fs::create_dir_all(install.join("bin")).expect("selected installation");
        fs::create_dir_all(&bin).expect("shared binaries");
        fs::write(install.join("bin/owned"), b"selected tool").expect("selected binary");
        symlink(install.join("bin/owned"), bin.join("owned")).expect("owned absolute link");
        symlink(
            "../tools/cargo/private-fixture/bin/owned",
            bin.join("owned-relative"),
        )
        .expect("owned relative link");
        symlink("/missing/private-user-command", bin.join("user-broken"))
            .expect("unrelated dangling link");
        fs::write(bin.join("user-target"), b"preserve user data").expect("user target");
        symlink("user-target", bin.join("user-relative")).expect("valid user relative link");
        let other = data.join("tools/cargo/other/bin/other");
        fs::create_dir_all(other.parent().expect("other parent")).expect("other installation");
        fs::write(&other, b"other tool").expect("other tool binary");
        symlink(&other, bin.join("other")).expect("other tool link");
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime")
                    .block_on(remove("private-fixture"))
                    .expect("remove selected tool");
            },
        );
        assert!(!install.exists(), "selected tool must be removed");
        assert!(fs::symlink_metadata(bin.join("owned")).is_err());
        assert!(fs::symlink_metadata(bin.join("owned-relative")).is_err());
        assert_eq!(
            fs::read_link(bin.join("user-broken")).expect("unrelated dangling link preserved"),
            PathBuf::from("/missing/private-user-command")
        );
        assert_eq!(
            fs::read(bin.join("user-relative")).expect("valid relative user command preserved"),
            b"preserve user data"
        );
        assert_eq!(
            fs::read(bin.join("other")).expect("other tool preserved"),
            b"other tool"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_venv_base_alias_is_not_published_as_a_tool_or_rejected_as_foreign() {
        let directory = tempfile::tempdir().expect("fixture directory");
        let venv = directory.path().join("venv");
        let status = Command::new("python3")
            .args(["-m", "venv", "--without-pip"])
            .arg(&venv)
            .status()
            .expect("Python venv prerequisite");
        assert!(status.success(), "real venv creation must succeed");
        // CPython 3.14 generates this alias itself. Characterize the same base
        // executable relation on older supported interpreters too.
        let alias = venv.join("bin/𝜋thon");
        if !alias.exists() {
            symlink("python3", &alias).expect("base interpreter alias");
        }
        let foreign = venv.join("bin/foreign-publisher-command");
        symlink("/bin/sh", &foreign).expect("foreign executable control");
        assert!(validate_tool_binary_containment(&venv).is_err());
        fs::remove_file(foreign).expect("remove negative control");
        validate_tool_binary_containment(&venv)
            .expect("real base interpreter aliases are plumbing");
        write_security_receipt(&venv, "pip", "fixture").expect("receipt excludes base aliases");
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(venv.join(".omg-security-receipt.json")).expect("receipt bytes"),
        )
        .expect("receipt JSON");
        assert_eq!(receipt["executable_sha256"], serde_json::json!({}));
        let bin = directory.path().join("shared-bin");
        fs::create_dir(&bin).expect("shared bin");
        link_binaries(&venv, &bin, true).expect("link actual venv");
        assert_eq!(fs::read_dir(bin).expect("shared entries").count(), 0);
        fs::remove_file(&alias).expect("replace interpreter alias control");
        symlink("/bin/sh", &alias).expect("foreign executable using alias name");
        let error = validate_tool_binary_containment(&venv)
            .expect_err("alias spelling must not admit a different base executable");
        assert!(error.to_string().contains("outside its installation"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_venv_base_alias_inspection_rejects_nonregular_targets_without_blocking() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::python_venv_base_alias_inspection_rejects_nonregular_targets_without_blocking",
        ) {
            return;
        }
        let directory = tempfile::tempdir().expect("alias fixture");
        let bin = directory.path().join("bin");
        fs::create_dir(&bin).expect("venv bin");
        let base = fs::canonicalize(which::which("python3").expect("Python3 prerequisite"))
            .expect("base interpreter");
        let config = directory.path().join("pyvenv.cfg");
        fs::write(&config, format!("executable = {}\n", base.display())).expect("venv config");
        let alias = bin.join("𝜋thon");
        nix::unistd::mkfifo(&alias, nix::sys::stat::Mode::S_IRWXU).expect("private alias FIFO");
        assert!(
            !is_venv_base_entry(directory.path(), &alias).expect("bounded alias inspection"),
            "a FIFO cannot be executable interpreter plumbing"
        );
        fs::remove_file(&alias).expect("remove alias FIFO");
        fs::copy(&base, &alias).expect("contained interpreter copy");
        let fifo_base = directory.path().join("fifo-base");
        nix::unistd::mkfifo(&fifo_base, nix::sys::stat::Mode::S_IRWXU).expect("private base FIFO");
        fs::write(&config, format!("executable = {}\n", fifo_base.display())).expect("FIFO config");
        assert!(
            !is_venv_base_entry(directory.path(), &alias).expect("bounded base inspection"),
            "a FIFO cannot be the recorded base executable"
        );
        fs::remove_file(&alias).expect("remove interpreter copy");
        symlink(&fifo_base, &alias).expect("alias pointing to nonregular base");
        assert!(!is_venv_base_entry(directory.path(), &alias).expect("nonregular equal target"));
    }

    #[cfg(target_os = "linux")]
    fn check_real_pip_entry_point_after_promotion(test_name: &str, with_spaces: bool) {
        if crate::core::testing::run_isolated_test(test_name) {
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("omg-pip-")
            .tempdir_in("/tmp")
            .expect("short private offline pip fixture");
        let root = directory.path().join(if with_spaces {
            "path with spaces and an apostrophe's value"
        } else {
            "plain"
        });
        let managers = root.join("managers");
        let tools = root.join("tools");
        let bin = root.join("bin");
        fs::create_dir_all(&managers).expect("private managers");
        fs::create_dir_all(&bin).expect("shared bin");
        let python = which::which("python3").expect("Python3 prerequisite");
        let wheel = managers.join("black-0.0.1-py3-none-any.whl");
        let wheel_output = Command::new(&python).args(["-c", r#"
import base64, hashlib, sys, zipfile
entries = {
    'worker03_black_fixture.py': b'def main():\n    print("offline-tool-runnable")\n',
    'black-0.0.1.dist-info/METADATA': b'Metadata-Version: 2.1\nName: black\nVersion: 0.0.1\n',
    'black-0.0.1.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    'black-0.0.1.dist-info/entry_points.txt': b'[console_scripts]\nblack = worker03_black_fixture:main\n',
}
records = []
for name, body in entries.items():
    digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b'=').decode()
    records.append(f'{name},sha256={digest},{len(body)}')
records.append('black-0.0.1.dist-info/RECORD,,')
entries['black-0.0.1.dist-info/RECORD'] = ('\n'.join(records) + '\n').encode()
with zipfile.ZipFile(sys.argv[1], 'w') as archive:
    for name, body in entries.items():
        archive.writestr(name, body)
"#]).arg(&wheel).output().expect("build offline wheel with stdlib");
        assert!(
            wheel_output.status.success(),
            "{}",
            String::from_utf8_lossy(&wheel_output.stderr)
        );
        // This fixture exercises genuine pip-generated interpreter headers at
        // the publication boundary; registry admission has separate owner tests.
        let manager = tools.join("pip");
        fs::create_dir_all(&manager).expect("manager directory");
        let staging = manager.join(".black.staging-offline");
        let installed = manager.join("black");
        let created = Command::new(&python)
            .args(["-I", "-B", "-m", "venv", "--copies"])
            .arg(&staging)
            .output()
            .expect("real offline venv");
        let stdout = String::from_utf8_lossy(&created.stdout);
        let stderr = String::from_utf8_lossy(&created.stderr);
        assert!(
            created.status.success(),
            "stdout: {stdout}\nstderr: {stderr}"
        );
        let installed_wheel = Command::new(staging.join("bin/python"))
            .args([
                "-I",
                "-B",
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
            ])
            .arg(&wheel)
            .output()
            .expect("genuine offline wheel installation");
        let stderr = String::from_utf8_lossy(&installed_wheel.stderr);
        assert!(installed_wheel.status.success(), "{stderr}");
        validate_tool_binary_containment(&staging).expect("real pip payload is contained");
        relocate_venv_entry_points(&staging, &installed)
            .expect("production entry point relocation");
        write_security_receipt(&staging, "pip", "black").expect("production executable receipt");
        fs::rename(&staging, &installed).expect("promote genuine installed wheel");
        link_binaries(&installed, &bin, true).expect("production shared-bin activation");
        assert!(
            !staging.exists(),
            "the old staging interpreter path must disappear"
        );
        let entry = fs::read_to_string(bin.join("black")).expect("installed console script");
        assert_eq!(
            entry.starts_with("#!/bin/sh\n'''exec' "),
            with_spaces,
            "exercise a direct interpreter header without spaces and a shell trampoline with spaces"
        );
        let output = Command::new(bin.join("black"))
            .output()
            .expect("promoted pip console entry point must execute after staging disappears");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"offline-tool-runnable\n");
        assert_eq!(
            fs::read_dir(tools.join("pip"))
                .expect("install entries")
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_pip_console_entry_point_survives_staging_promotion() {
        check_real_pip_entry_point_after_promotion(
            "cli::tool::tests::real_pip_console_entry_point_survives_staging_promotion",
            false,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_pip_console_entry_point_survives_staging_promotion_with_spaces() {
        check_real_pip_entry_point_after_promotion(
            "cli::tool::tests::real_pip_console_entry_point_survives_staging_promotion_with_spaces",
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn npm_review_identity_rejects_changes_to_imported_manager_code_and_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let tools = temp.path().join("tools");
        let managers = temp.path().join("managers");
        fs::create_dir_all(&managers).unwrap();
        let npm = managers.join("npm");
        fs::write(&npm, b"#!/bin/sh\nexit 0\n").unwrap();
        prepare_managed_npm_fixture(&tools, &npm);
        let version = temp.path().join("versions/node/24.22.3");
        fs::create_dir_all(version.join("lib/node_modules/npm/lib")).unwrap();
        let imported = version.join("lib/node_modules/npm/lib/cli.js");
        fs::write(&imported, b"module.exports = 'reviewed';\n").unwrap();
        let runtime = ManagedNpm::open(&tools).unwrap();
        fs::write(&imported, b"module.exports = 'modified';\n").unwrap();
        assert!(
            runtime.verify().is_err(),
            "changing an imported npm module must invalidate reviewed manager identity"
        );
        fs::write(&imported, b"module.exports = 'reviewed';\n").unwrap();
        runtime.verify().unwrap();
        fs::write(
            version.join("lib/node_modules/npm/package.json"),
            br#"{"version":"11.16.0"}"#,
        )
        .unwrap();
        assert!(
            runtime.verify().is_err(),
            "changing npm package metadata must invalidate reviewed manager identity"
        );
    }

    async fn install_managed_fixture(
        manager: &str,
        package: &str,
        name: &str,
        tools: &Path,
        bin: &Path,
    ) -> Result<()> {
        install_managed_with_advisories(
            manager,
            package,
            name,
            tools,
            bin,
            std::sync::Arc::new(TestNpmAdvisories::default()),
            crate::runtimes::security::RuntimeSecurity::fixture(),
        )
        .await
    }

    #[cfg(unix)]
    pub(super) fn prepare_managed_registry_fixture(
        tools: &Path,
        runtime: &str,
        programs: &[(&str, &Path)],
    ) {
        use std::os::unix::fs::PermissionsExt as _;
        let versions = tools.parent().unwrap().join("versions").join(runtime);
        let version = versions.join("1.78.0");
        fs::create_dir_all(version.join("bin")).expect("managed runtime directory");
        for (name, source) in programs {
            let target = version.join("bin").join(name);
            fs::copy(source, &target).expect("contained synthetic manager implementation");
            fs::set_permissions(target, fs::Permissions::from_mode(0o755))
                .expect("managed command executable");
        }
        crate::runtimes::security::fixture_prepare(runtime, "1.78.0", &version, &version)
            .expect("explicit real fixture admission");
        symlink(&version, versions.join("current")).expect("selected owned fixture runtime");
    }

    #[cfg(unix)]
    fn prepare_managed_npm_fixture(tools: &Path, npm: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let versions = tools.parent().unwrap().join("versions/node");
        let version = versions.join("24.22.3");
        fs::create_dir_all(version.join("bin")).unwrap();
        fs::create_dir_all(version.join("lib/node_modules/npm/bin")).unwrap();
        let node = version.join("bin/node");
        let executable = npm.to_string_lossy().replace('\'', "'\\''");
        fs::write(&node, format!("#!/bin/sh\nshift\nwhile [ \"${{1#--}}\" != \"$1\" ]; do shift; done\nexec '{executable}' \"$@\"\n")).unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
        let cli = version.join("lib/node_modules/npm/bin/npm-cli.js");
        fs::write(
            &cli,
            b"// A fake managed Node dispatches to the owned shell fixture.\n",
        )
        .unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            version.join("lib/node_modules/npm/package.json"),
            br#"{"version":"11.15.0"}"#,
        )
        .unwrap();
        fs::write(
            version.join("lib/node_modules/npm/imported.js"),
            b"module.exports = 1;\n",
        )
        .unwrap();
        symlink(&cli, version.join("bin/npm")).unwrap();
        symlink(&version, versions.join("current")).unwrap();
        crate::runtimes::security::fixture_install_identity("node", &version).unwrap();
        write_npm_lock_fixture(npm.parent().unwrap());
    }

    fn write_npm_lock_fixture(directory: &Path) {
        let lock = serde_json::json!({"lockfileVersion":3,"packages":{
            "":{"dependencies":{"fixture-tool":"1.0.0"}},
            "node_modules/fixture-tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/fixture-tool/-/fixture-tool-1.0.0.tgz","integrity":"sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}
        }});
        fs::write(
            directory.join("lock.fixture.json"),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn sources_without_gem_coverage_cannot_authorize_gems() {
        use crate::core::security::vulnerability::VulnerabilitySource as _;
        assert!(
            TestNpmAdvisories::default()
                .require_clean_gems(&[("fixture".into(), "1".into())])
                .await
                .is_err()
        );
    }

    #[derive(Default)]
    struct TestNpmAdvisories {
        findings: Vec<crate::core::security::scan::Vulnerability>,
        replacement: Option<Vec<crate::core::security::scan::Vulnerability>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl crate::core::security::vulnerability::VulnerabilitySource for TestNpmAdvisories {
        fn assess_packages<'a>(
            &'a self,
            packages: &'a [crate::package_managers::types::SecurityPackage],
            _use_case: crate::core::security::vulnerability::AssessmentUse,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = std::result::Result<
                            Vec<crate::core::security::vulnerability::PackageAssessment>,
                            crate::core::security::vulnerability::VulnerabilityError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                let previous = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let findings = if previous > 0 {
                    self.replacement.as_ref().unwrap_or(&self.findings)
                } else {
                    &self.findings
                };
                Ok(packages
                    .iter()
                    .map(
                        |package| crate::core::security::vulnerability::PackageAssessment {
                            package: package.clone(),
                            coverage:
                                crate::core::security::vulnerability::PackageCoverage::Assessed {
                                    provenance:
                                        crate::core::security::scan::AdvisoryProvenance::Osv {
                                            ecosystem: "npm".into(),
                                        },
                                },
                            findings: findings.clone(),
                        },
                    )
                    .collect())
            })
        }
    }

    #[cfg(unix)]
    fn with_managed_fixture_environment(path: &std::ffi::OsStr, test: impl FnOnce()) {
        temp_env::with_vars(
            [
                ("PATH", Some(path)),
                (ALLOW_NPM_SCRIPTS_ENV, None),
                (ALLOW_PIP_SDISTS_ENV, None),
                (ALLOW_CARGO_UNLOCKED_ENV, None),
                (ALLOW_HOST_ENV, None),
                (ALLOW_UNVERIFIED_ENV, None),
                (ALLOW_GO_CGO_ENV, None),
                (ALLOW_GO_TOOLCHAIN_ENV, None),
            ],
            test,
        );
    }

    #[cfg(unix)]
    #[test]
    fn language_installs_refuse_ambient_managers_before_execution() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::language_installs_refuse_ambient_managers_before_execution",
        ) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        for (manager, package, executable) in [
            ("cargo", "fixture-crate", "cargo"),
            ("go", "example.org/fixture", "go"),
            ("pip", "fixture-python", "python3"),
        ] {
            let owner = tempfile::tempdir().unwrap();
            let managers = owner.path().join("managers");
            let tools = owner.path().join("tools");
            let bin = owner.path().join("bin");
            fs::create_dir_all(&managers).unwrap();
            let marker = owner.path().join("ambient-executed");
            let program = managers.join(executable);
            fs::write(
                &program,
                format!(
                    "#!/bin/sh\nprintf attempted > '{}'\nexit 1\n",
                    marker.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            let old = tools.join(manager).join("fixture-tool/bin/fixture-tool");
            fs::create_dir_all(old.parent().unwrap()).unwrap();
            fs::write(&old, b"previous version").unwrap();
            let mut paths = vec![managers];
            paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
            let path = std::env::join_paths(paths).unwrap();
            with_managed_fixture_environment(&path, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                assert!(
                    runtime
                        .block_on(install_managed(
                            manager,
                            package,
                            "fixture-tool",
                            &tools,
                            &bin
                        ))
                        .is_err()
                );
                assert!(
                    !marker.exists(),
                    "{manager} executed an ambient manager before managed-runtime admission"
                );
                assert_eq!(fs::read(&old).unwrap(), b"previous version");
            });
        }
    }

    #[cfg(unix)]
    #[test]
    fn npm_advisory_refusal_precedes_materialization_and_preserves_previous_tool() {
        let name = "cli::tool::tests::npm_advisory_refusal_precedes_materialization_and_preserves_previous_tool";
        if crate::core::testing::run_isolated_test(name) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        assert!(matches!(
            nix::unistd::setsid(),
            Ok(_) | Err(nix::errno::Errno::EPERM)
        ));
        let temp = tempfile::tempdir().unwrap();
        let managers = temp.path().join("managers");
        let tools = temp.path().join("tools");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&managers).unwrap();
        let npm = managers.join("npm");
        fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
printf '%s\n' "$1" >> "$fixture/phases"
case "$1" in
install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
*) mkdir -p "$3/node_modules"; exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
        prepare_managed_npm_fixture(&tools, &npm);
        let old = tools.join("npm/fixture-tool/bin/fixture-tool");
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, b"previous tool").unwrap();
        fs::create_dir_all(&bin).unwrap();
        symlink(&old, bin.join("fixture-tool")).unwrap();
        let source = TestNpmAdvisories {
            findings: vec![crate::core::security::scan::Vulnerability {
                id: "CVE-2021-23337".into(),
                summary: "Synthetic affected-package fixture".into(),
                applicability: crate::core::security::scan::FindingApplicability::Applicable,
                score: None,
                advisory_severity: None,
                native_advisory: None,
                affected_installed: Vec::new(),
            }],
            ..TestNpmAdvisories::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime
            .block_on(install_managed_with_advisories(
                "npm",
                "fixture-tool@1.0.0",
                "fixture-tool",
                &tools,
                &bin,
                std::sync::Arc::new(source),
                crate::runtimes::security::RuntimeSecurity::fixture(),
            ))
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("SECURITY WARNING")
                && message.contains("CVE-2021-23337")
                && message.contains("https://www.cve.org/CVERecord?id=CVE-2021-23337"),
            "{message}"
        );
        assert!(
            message.contains("attended controlling terminal"),
            "{message}"
        );
        assert_eq!(
            fs::read_to_string(managers.join("phases")).unwrap(),
            "install\n"
        );
        assert_eq!(
            fs::read(bin.join("fixture-tool")).unwrap(),
            b"previous tool"
        );
        assert_eq!(fs::read_dir(tools.join("npm")).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn npm_requires_managed_node_and_supported_resolver_before_any_manager_executes() {
        let name = "cli::tool::tests::npm_requires_managed_node_and_supported_resolver_before_any_manager_executes";
        if crate::core::testing::run_isolated_test(name) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let tools = temp.path().join("tools");
        let bin = temp.path().join("bin");
        let managers = temp.path().join("managers");
        fs::create_dir_all(&managers).unwrap();
        let npm = managers.join("npm");
        fs::write(
            &npm,
            b"#!/bin/sh\nprintf executed > \"$(dirname \"$0\")/executed\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
        let mut paths = vec![managers.clone()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).unwrap();
        with_managed_fixture_environment(&path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let error = runtime
                .block_on(install_managed(
                    "npm",
                    "fixture-tool",
                    "fixture-tool",
                    &tools,
                    &bin,
                ))
                .unwrap_err();
            assert!(format!("{error:#}").contains("active OMG-managed Node"));
            assert!(!managers.join("executed").exists());
            prepare_managed_npm_fixture(&tools, &npm);
            fs::write(
                temp.path()
                    .join("versions/node/24.22.3/lib/node_modules/npm/package.json"),
                br#"{"version":"10.9.0"}"#,
            )
            .unwrap();
            let error = runtime
                .block_on(install_managed(
                    "npm",
                    "fixture-tool",
                    "fixture-tool",
                    &tools,
                    &bin,
                ))
                .unwrap_err();
            assert!(format!("{error:#}").contains("npm >=11.15.0"));
            assert!(!managers.join("executed").exists());
            assert_eq!(fs::read_dir(tools.join("npm")).unwrap().count(), 0);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn npm_terminal_consent_binds_the_transaction_and_keeps_signatures_mandatory() {
        const NAME: &str = "cli::tool::tests::npm_terminal_consent_binds_the_transaction_and_keeps_signatures_mandatory";
        if crate::core::testing::run_isolated_test_with_timeout(
            NAME,
            std::time::Duration::from_secs(90),
        ) {
            return;
        }
        let Ok(case) = std::env::var("OMG_NPM_ADVISORY_CASE") else {
            let output = Command::new(
                crate::core::privilege::root_controlled_program_path("python3").unwrap(),
            )
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/test-npm-advisory-consent.py"))
            .arg("--unit")
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["passed"], 16);
            assert_eq!(result["cases"].as_array().unwrap().len(), 16);
            println!("{}", String::from_utf8_lossy(&output.stdout));
            return;
        };
        use std::os::unix::fs::PermissionsExt as _;
        let root = PathBuf::from(std::env::var_os("OMG_NPM_ADVISORY_ROOT").unwrap());
        assert!(
            root.is_absolute() && root.is_dir() && fs::read_dir(&root).unwrap().count() == 0,
            "the terminal driver must supply an empty owned case directory"
        );
        let managers = root.join("managers");
        let tools = root.join("tools");
        let bin = root.join("bin");
        fs::create_dir_all(&managers).unwrap();
        fs::create_dir_all(&bin).unwrap();
        let npm = managers.join("npm");
        fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
printf '%s\n' "$1" >> "$fixture/phases"
case "$1" in
install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
ci)
  mkdir -p "$3/node_modules/.bin"
  mkdir -p "$3/node_modules/fixture-tool"
  printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
  printf '#!/bin/sh\necho accepted-version\n' > "$3/node_modules/.bin/fixture-tool"
  chmod 755 "$3/node_modules/.bin/fixture-tool"
  ;;
audit) test ! -f "$fixture/reject-signature" ;;
rebuild) test -f "$fixture/allow-rebuild" ;;
*) exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
        prepare_managed_npm_fixture(&tools, &npm);
        if case == "signature-reject" {
            fs::write(managers.join("reject-signature"), b"reject").unwrap();
        }
        if case == "scripts-permitted" {
            fs::write(managers.join("allow-rebuild"), b"allow").unwrap();
        }
        let old = tools.join("npm/fixture-tool/bin/fixture-tool");
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, b"previous tool").unwrap();
        symlink(&old, bin.join("fixture-tool")).unwrap();
        let finding = crate::core::security::scan::Vulnerability {
            id: "CVE-2021-23337".into(),
            summary: "Synthetic affected-package fixture".into(),
            applicability: crate::core::security::scan::FindingApplicability::Applicable,
            score: None,
            advisory_severity: None,
            native_advisory: None,
            affected_installed: Vec::new(),
        };
        let mut source = TestNpmAdvisories {
            findings: vec![finding.clone()],
            ..TestNpmAdvisories::default()
        };
        if case == "evidence-change" {
            let mut changed = finding;
            changed.id = "CVE-2026-12345".into();
            source.replacement = Some(vec![changed]);
        }
        let mut paths = vec![managers];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).unwrap();
        with_managed_fixture_environment(&path, || {
            temp_env::with_var(
                ALLOW_NPM_SCRIPTS_ENV,
                if case == "scripts-permitted" {
                    Some("fixture-tool@1.0.0")
                } else {
                    None
                },
                || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let result = runtime.block_on(install_managed_with_advisories(
                        "npm",
                        "fixture-tool@1.0.0",
                        "fixture-tool",
                        &tools,
                        &bin,
                        std::sync::Arc::new(source),
                        crate::runtimes::security::RuntimeSecurity::fixture(),
                    ));
                    let expected = matches!(case.as_str(), "accept" | "scripts-permitted");
                    assert_eq!(result.is_ok(), expected, "{case}: {result:?}");
                    if let Err(error) = &result {
                        let message = format!("{error:#}");
                        let expected = match case.as_str() {
                            "lock-change"
                            | "runtime-change"
                            | "manager-library-change"
                            | "manager-metadata-change"
                            | "evidence-change" => "changed",
                            "signature-reject" => "signature/provenance",
                            "no-tty" => "attended controlling terminal",
                            "eof" => "terminal closed",
                            _ => "declined",
                        };
                        assert!(message.contains(expected), "{case}: {message}");
                        println!("{message}");
                    }
                    println!(
                        "OMG_NPM_ADVISORY_RESULT={}",
                        serde_json::json!({"case":case,"installed":result.is_ok()})
                    );
                },
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn dropping_successful_managed_install_still_verifies_and_activates() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::dropping_successful_managed_install_still_verifies_and_activates",
        ) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::Duration;

        let temp = tempfile::tempdir().expect("fixture directory");
        let managers = temp.path().join("managers");
        let tools = temp.path().join("tools");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&managers).expect("manager directory");
        let npm = managers.join("npm");
        fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
case "$1" in
  install)
    printf '%s' '{"lockfileVersion":3,"packages":{"":{"dependencies":{"fixture-tool":"1.0.0"}},"node_modules/fixture-tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/fixture-tool/-/fixture-tool-1.0.0.tgz","integrity":"sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}}}' > "$3/package-lock.json"
    ;;
  ci)
    mkdir -p "$3/node_modules/.bin"
    mkdir -p "$3/node_modules/fixture-tool"
    printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
    printf '#!/bin/sh\necho new-version\n' > "$3/node_modules/.bin/fixture-tool"
    chmod 755 "$3/node_modules/.bin/fixture-tool"
    printf started > "$fixture/started"
    attempts=0
    while [ -f "$fixture/hold" ]; do
      [ "$attempts" -lt 1000 ] || exit 124
      attempts=$((attempts + 1))
      sleep 0.01
    done
    ;;
  audit)
    test -f "$4/node_modules/.bin/fixture-tool" || exit 1
    printf verified > "$fixture/verified"
    ;;
  *) exit 1 ;;
esac
"#,
        )
        .expect("disposable manager");
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).expect("manager permissions");
        prepare_managed_npm_fixture(&tools, &npm);
        let install_dir = tools.join("npm/fixture-tool");
        let previous = install_dir.join("bin/fixture-tool");
        fs::create_dir_all(previous.parent().expect("previous directory"))
            .expect("previous installation");
        fs::write(&previous, b"previous version").expect("previous tool");
        fs::create_dir_all(&bin).expect("shared bin");
        symlink(&previous, bin.join("fixture-tool")).expect("previous link");
        let mut paths = vec![managers.clone()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).expect("fixture PATH");
        with_managed_fixture_environment(&path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            // Dropping the marker releases the child, including when assertions unwind.
            let hold = tempfile::Builder::new()
                .prefix("hold")
                .rand_bytes(0)
                .tempfile_in(&managers)
                .expect("manager release gate");
            runtime.block_on(async {
                let install = install_managed("npm", "fixture-tool", "fixture-tool", &tools, &bin);
                {
                    tokio::pin!(install);
                    tokio::select! {
                        biased;
                        outcome = &mut install => panic!("install completed before cancellation: {outcome:?}"),
                        () = async {
                            tokio::time::timeout(Duration::from_secs(5), async {
                                while !managers.join("started").exists() {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.expect("manager must start without blocking the executor");
                        } => {}
                    }
                }
                assert!(!managers.join("verified").exists(), "verification has not run yet");
                assert_eq!(fs::read(bin.join("fixture-tool")).expect("previous link"), b"previous version");
                drop(hold);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while fs::read(bin.join("fixture-tool")).ok().as_deref() != Some(b"#!/bin/sh\necho new-version\n")
                        || fs::read_dir(tools.join("npm")).expect("manager directory").count() != 1
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("owned worker must finish verification and activation");
                assert!(managers.join("verified").exists(), "signatures checked before publication");
                assert_eq!(fs::read_link(bin.join("fixture-tool")).expect("new link"), install_dir.join("node_modules/.bin/fixture-tool"));
            });
        });
        assert_fresh_owned_npm_publication(temp.path(), &path);
    }

    #[cfg(unix)]
    fn assert_fresh_owned_npm_publication(root: &Path, path: &std::ffi::OsStr) {
        with_managed_fixture_environment(path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            let fresh_tools = root.join("fresh-tools");
            let fresh_bin = root.join("fresh-bin");
            let fresh_install = fresh_tools.join("npm/fixture-tool");
            fs::create_dir(&fresh_bin).expect("fresh shared bin directory");
            assert!(
                !fresh_install.exists(),
                "fixture has no previous installation"
            );
            runtime
                .block_on(install_managed_fixture(
                    "npm",
                    "fixture-tool",
                    "fixture-tool",
                    &fresh_tools,
                    &fresh_bin,
                ))
                .expect("publish and activate a first installation");
            let installed_command = fresh_bin.join("fixture-tool");
            assert_eq!(
                fs::read_link(&installed_command).expect("fresh tool activation"),
                fresh_install.join("node_modules/.bin/fixture-tool")
            );
            assert_eq!(
                fs::read(&installed_command).expect("published fresh tool"),
                b"#!/bin/sh\necho new-version\n"
            );
            assert_eq!(
                fs::read_dir(fresh_tools.join("npm"))
                    .expect("fresh manager directory")
                    .count(),
                1,
                "successful first installation leaves only the published tool"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn dropping_managed_install_keeps_child_and_cleanup_owned() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::dropping_managed_install_keeps_child_and_cleanup_owned",
        ) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::Duration;

        let temp = tempfile::tempdir().expect("fixture directory");
        let managers = temp.path().join("managers");
        let tools = temp.path().join("tools");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&managers).expect("manager directory");
        let npm = managers.join("npm");
        fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
printf started > "$fixture/started"
attempts=0
while [ -f "$fixture/hold" ]; do
  [ "$attempts" -lt 1000 ] || exit 124
  attempts=$((attempts + 1))
  sleep 0.01
done
printf finished > "$fixture/finished"
exit 1
"#,
        )
        .expect("disposable manager");
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).expect("manager permissions");
        prepare_managed_npm_fixture(&tools, &npm);
        let previous = tools.join("npm/fixture-tool/bin/fixture-tool");
        fs::create_dir_all(previous.parent().expect("previous directory"))
            .expect("previous installation");
        fs::write(&previous, b"previous version").expect("previous tool");

        let mut paths = vec![managers.clone()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).expect("fixture PATH");
        with_managed_fixture_environment(&path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            // Dropping the marker releases the child, including when assertions unwind.
            let hold = tempfile::Builder::new()
                .prefix("hold")
                .rand_bytes(0)
                .tempfile_in(&managers)
                .expect("manager release gate");
            runtime.block_on(async {
                let install = install_managed("npm", "fixture-tool", "fixture-tool", &tools, &bin);
                {
                    tokio::pin!(install);
                    tokio::select! {
                        biased;
                        outcome = &mut install => panic!("install completed before cancellation: {outcome:?}"),
                        () = async {
                            tokio::time::timeout(Duration::from_secs(5), async {
                                while !managers.join("started").exists() {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.expect("manager must start without blocking the executor");
                        } => {}
                    }
                } // Drop the caller while the worker still owns its child and staging tree.
                assert!(!managers.join("finished").exists(), "child is still running");
                assert_eq!(fs::read(&previous).expect("previous tool"), b"previous version");
                assert_eq!(fs::read_dir(tools.join("npm")).expect("manager directory").count(), 2);
                // Caller cancellation must not release the worker's admission
                // permit while its child is still running. A queued, cancelled
                // install must not create another staging tree or child.
                let queued = install_managed("npm", "fixture-tool", "queued-tool", &tools, &bin);
                {
                    tokio::pin!(queued);
                    tokio::select! {
                        biased;
                        outcome = &mut queued => panic!("queued install ran before the worker finished: {outcome:?}"),
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
                assert_eq!(
                    fs::read_dir(tools.join("npm")).expect("manager directory").count(),
                    2,
                    "cancelled queued install must not create staging",
                );
                drop(hold);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !managers.join("finished").exists()
                        || fs::read_dir(tools.join("npm")).expect("manager directory").count() != 1
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("owned worker must wait for the child and clean staging");
                assert_eq!(fs::read(&previous).expect("previous tool"), b"previous version");
            });
        });
    }

    /// A slow disposable manager must not delay unrelated current-thread work.
    /// Exercise the real installation path without contacting a registry.
    #[cfg(unix)]
    #[test]
    fn slow_managed_install_does_not_starve_current_thread_timer() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::slow_managed_install_does_not_starve_current_thread_timer",
        ) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, Instant};

        let temp = tempfile::tempdir().expect("fixture directory");
        let managers = temp.path().join("managers");
        let tools = temp.path().join("tools");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&managers).expect("manager directory");
        let marker = managers
            .join("started")
            .to_string_lossy()
            .replace('\'', "'\\''");
        for executable in ["npm", "cargo", "python3", "go"] {
            let program = managers.join(executable);
            fs::write(
                &program,
                format!("#!/bin/sh\nif [ \"$1\" = --version ]; then exit 0; fi\nprintf started > '{marker}'\nsleep 1\nexit 1\n"),
            )
            .expect("disposable manager");
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755))
                .expect("manager permissions");
        }
        prepare_managed_npm_fixture(&tools, &managers.join("npm"));
        prepare_managed_registry_fixture(
            &tools,
            "rust",
            &[
                ("cargo", managers.join("cargo").as_path()),
                ("rustc", managers.join("cargo").as_path()),
            ],
        );
        prepare_managed_registry_fixture(
            &tools,
            "python",
            &[("python3", managers.join("python3").as_path())],
        );
        prepare_managed_registry_fixture(&tools, "go", &[("go", managers.join("go").as_path())]);
        fs::create_dir_all(&bin).expect("shared bin directory");

        let mut paths = vec![managers.clone()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).expect("fixture PATH");
        with_managed_fixture_environment(&path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            let mut starved_managers = Vec::new();
            for (manager, expected_error) in [
                ("npm", "NPM install"),
                ("cargo", "Cargo metadata resolution"),
                ("pip", "Create isolated managed-Python installer"),
                ("go", "Go public module metadata"),
            ] {
                let previous = tools.join(manager).join("fixture-tool/bin/fixture-tool");
                fs::create_dir_all(previous.parent().expect("previous tool directory"))
                    .expect("previous installation");
                fs::write(&previous, b"previous version").expect("previous tool");
                runtime.block_on(async {
                    let started = Instant::now();
                    let request = if manager == "go" {
                        "example.com/fixture-tool"
                    } else {
                        "fixture-tool"
                    };
                    let (outcome, tick_elapsed) = tokio::join!(
                        biased;
                        install_managed(manager, request, "fixture-tool", &tools, &bin),
                        async {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            started.elapsed()
                        },
                    );
                    let error = outcome.expect_err("fixture manager deliberately fails");
                    assert!(
                        error.to_string().contains(expected_error),
                        "{manager}: {error:#}"
                    );
                    assert!(managers.join("started").is_file(), "fixture must run");
                    assert!(
                        started.elapsed() >= Duration::from_millis(900),
                        "the slow owned manager must actually execute its delay"
                    );
                    fs::remove_file(managers.join("started")).expect("reset manager marker");
                    assert_eq!(
                        fs::read(&previous).expect("previous tool"),
                        b"previous version"
                    );
                    assert_eq!(
                        fs::read_dir(tools.join(manager))
                            .expect("manager installation directory")
                            .count(),
                        1,
                        "failed installation must remove staging and retain the old tool",
                    );
                    eprintln!("{manager}: 50ms timer completed at {tick_elapsed:?}");
                    if tick_elapsed >= Duration::from_millis(500) {
                        starved_managers.push((manager, tick_elapsed));
                    }
                });
            }
            assert!(
                starved_managers.is_empty(),
                "50ms timer was starved by managers: {starved_managers:?}",
            );
        });
    }

    #[test]
    fn virtualenv_activation_scripts_are_not_linkable_tools() {
        for script in ["activate", "activate.csh", "activate.fish", "Activate.ps1"] {
            assert!(is_venv_base_tool(std::ffi::OsStr::new(script)), "{script}");
        }
        assert!(!is_venv_base_tool(std::ffi::OsStr::new("reactivate")));
    }

    /// Package-manager commands must be rooted at the isolated staging
    /// directory, never at the caller's project: cargo and npm walk up from
    /// the CWD to discover `.cargo/config.toml` / `.npmrc`.
    #[test]
    fn package_manager_commands_run_from_the_staging_directory() {
        let staging = tempfile::tempdir().expect("staging directory");
        for program in ["cargo", "npm", "go", "/tmp/whatever/python3"] {
            let command = manager_command(program, staging.path());
            assert_eq!(command.get_current_dir(), Some(staging.path()), "{program}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn package_exceptions_require_an_exact_comma_delimited_match() {
        temp_env::with_var(
            ALLOW_NPM_SCRIPTS_ENV,
            Some("eslint,@scope/tool, exact "),
            || {
                assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "eslint"));
                assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "@scope/tool"));
                assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "exact"));
                assert!(!package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "es"));
                assert!(!package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "tool"));
            },
        );
    }

    #[test]
    fn managed_package_grammar_rejects_alternate_sources() {
        for (manager, package) in [
            ("npm", "owner/repository"),
            ("npm", "@scope/name/extra"),
            ("pip", "relative/package"),
            ("cargo", "relative/crate"),
            ("pacman", "core/fixture-tool"),
            ("pacman", "fixture-tool@stable"),
            ("unknown-manager", "eslint"),
        ] {
            assert!(
                validate_managed_package(manager, package).is_err(),
                "{manager} accepted {package}"
            );
        }
        for (manager, package) in [
            ("npm", "eslint"),
            ("npm", "@angular/cli"),
            ("pip", "yt-dlp"),
            ("cargo", "cargo-audit"),
            ("pacman", "fixture-tool++"),
            ("go", "github.com/rakyll/hey"),
            ("go", "github.com/rakyll/hey@v0.1.4"),
        ] {
            validate_managed_package(manager, package)
                .unwrap_or_else(|error| panic!("{manager} rejected {package}: {error}"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn host_environment_exception_is_scoped_to_manager_and_package() {
        temp_env::with_var(ALLOW_HOST_ENV, Some("npm:private-cli"), || {
            assert!(host_environment_is_allowed("npm", "private-cli"));
            assert!(!host_environment_is_allowed("cargo", "private-cli"));
            assert!(!host_environment_is_allowed("npm", "other"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn active_overrides_report_only_the_matching_manager_and_package() {
        temp_env::with_vars(
            [
                (ALLOW_NPM_SCRIPTS_ENV, Some("reviewed")),
                (ALLOW_PIP_SDISTS_ENV, Some("reviewed")),
                (ALLOW_HOST_ENV, Some("npm:reviewed")),
                (ALLOW_UNVERIFIED_ENV, Some("npm:reviewed")),
                (ALLOW_GO_CGO_ENV, Some("reviewed")),
                (ALLOW_GO_TOOLCHAIN_ENV, Some("reviewed")),
            ],
            || {
                assert_eq!(
                    active_security_overrides("npm", "reviewed"),
                    vec![ALLOW_NPM_SCRIPTS_ENV, ALLOW_HOST_ENV, ALLOW_UNVERIFIED_ENV]
                );
                assert!(active_security_overrides("pip", "reviewed").is_empty());
                assert_eq!(
                    active_security_overrides("go", "reviewed"),
                    vec![ALLOW_GO_CGO_ENV]
                );
                assert!(active_security_overrides("npm", "other").is_empty());
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn security_receipt_records_effective_policy() {
        let staging = tempfile::tempdir().expect("staging directory");
        fs::create_dir_all(staging.path().join("bin")).expect("bin directory");
        fs::write(staging.path().join("bin/tool"), b"verified executable").expect("tool fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                staging.path().join("bin/tool"),
                fs::Permissions::from_mode(0o755),
            )
            .expect("executable fixture");
        }
        temp_env::with_vars(
            [
                (ALLOW_GO_CGO_ENV, Some("example.com/tool")),
                (ALLOW_GO_TOOLCHAIN_ENV, None),
                (ALLOW_HOST_ENV, None),
            ],
            || {
                write_security_receipt(staging.path(), "go", "example.com/tool")
                    .expect("security receipt");
            },
        );
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(staging.path().join(".omg-security-receipt.json"))
                .expect("read security receipt"),
        )
        .expect("parse security receipt");
        assert_eq!(receipt["manager"], "go");
        assert_eq!(receipt["source_policy"], "pinned-public");
        assert_eq!(receipt["protections"]["go_checksum_database"], true);
        assert_eq!(receipt["protections"]["go_cgo_disabled"], false);
        assert_eq!(receipt["protections"]["go_local_toolchain_only"], true);
        assert_eq!(receipt["protections"]["installer_stdin_closed"], true);
        assert_eq!(
            receipt["protections"]["linux_no_new_privs"],
            cfg!(target_os = "linux")
        );
        assert_eq!(
            receipt["executable_sha256"]["bin/tool"],
            hex::encode(Sha256::digest(b"verified executable"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn binary_preflight_rejects_links_outside_the_installation() {
        let staging = tempfile::tempdir().expect("staging directory");
        let external = tempfile::NamedTempFile::new().expect("external file fixture");
        let bin = staging.path().join("bin");
        fs::create_dir_all(&bin).expect("bin directory");
        symlink(external.path(), bin.join("escaped")).expect("external link fixture");
        let error = validate_tool_binary_containment(staging.path())
            .expect_err("external binary link must fail closed");
        assert!(
            error.to_string().contains("outside its installation"),
            "unexpected rejection: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_cleanup_removes_only_broken_links_owned_by_the_tool() {
        let temp = tempfile::tempdir().expect("temp directory");
        let install = temp.path().join("tools/npm/example");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&bin).expect("bin directory");
        symlink(install.join("bin/new-only"), bin.join("new-only")).expect("managed broken link");
        symlink("/missing/foreign", bin.join("foreign")).expect("foreign broken link");

        cleanup_broken_managed_links(&bin, &install).expect("cleanup");

        assert!(fs::symlink_metadata(bin.join("new-only")).is_err());
        assert!(fs::symlink_metadata(bin.join("foreign")).is_ok());
    }

    #[test]
    fn secured_commands_use_an_isolated_home() {
        let staging = tempfile::tempdir().expect("staging directory");
        let executable = staging.path().join("bin/manager");
        fs::create_dir_all(executable.parent().expect("manager parent"))
            .expect("manager directory");
        fs::write(&executable, b"fixture").expect("manager fixture");
        // Use a distinct package from the parallel host-environment opt-out test.
        let command =
            secured_manager_command(&executable, staging.path(), "npm", "isolated-fixture")
                .expect("secured command");
        let variables: std::collections::HashMap<_, _> = command
            .get_envs()
            .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value.to_owned())))
            .collect();
        assert_eq!(
            variables.get(std::ffi::OsStr::new("HOME")),
            Some(&staging.path().join(".manager-home").into_os_string())
        );
        assert!(!variables.contains_key(std::ffi::OsStr::new("NPM_TOKEN")));
        assert!(!variables.contains_key(std::ffi::OsStr::new("SSH_AUTH_SOCK")));
        assert!(!variables.contains_key(std::ffi::OsStr::new("AWS_SECRET_ACCESS_KEY")));
        #[cfg(unix)]
        {
            assert_eq!(command.get_current_dir(), Some(Path::new("/")));
            let path = variables
                .get(std::ffi::OsStr::new("PATH"))
                .expect("isolated PATH");
            let entries: Vec<_> = std::env::split_paths(path).collect();
            assert_eq!(entries.first().map(PathBuf::as_path), executable.parent());
            assert!(entries.contains(&PathBuf::from("/usr/bin")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn secured_commands_resolve_owned_path_and_report_missing_manager() {
        if crate::core::testing::run_isolated_test(
            "cli::tool::tests::secured_commands_resolve_owned_path_and_report_missing_manager",
        ) {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = tempfile::tempdir().expect("manager fixture directory");
        let executable = fixture.path().join("omg-managed-fixture");
        fs::write(&executable, b"fixture").expect("create owned manager");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
            .expect("make the owned fixture executable");
        let staging = tempfile::tempdir().expect("staging directory");
        with_managed_fixture_environment(fixture.path().as_os_str(), || {
            let command = secured_manager_command(
                "omg-managed-fixture",
                staging.path(),
                "npm",
                "lookup-fixture",
            )
            .expect("resolve the owned manager");
            #[cfg(target_os = "linux")]
            assert_eq!(command.get_args().last(), Some(executable.as_os_str()));
            #[cfg(not(target_os = "linux"))]
            assert_eq!(command.get_program(), executable.as_os_str());

            let error = secured_manager_command(
                "omg-missing-manager",
                staging.path(),
                "npm",
                "lookup-fixture",
            )
            .expect_err("unavailable manager must be rejected");
            let diagnostic = format!("{error:#}");
            assert!(
                diagnostic.contains("Failed to resolve npm executable 'omg-missing-manager'"),
                "{diagnostic}"
            );
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial]
    fn secured_commands_close_stdin_and_forbid_new_privileges() {
        let staging = tempfile::tempdir().expect("staging directory");
        let assert_restricted = || {
            let status = secured_manager_command("/bin/sh", staging.path(), "npm", "eslint")
                .expect("secured command")
                .args([
                    "-c",
                    "grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status && ! read value",
                ])
                .status()
                .expect("execute secured command");
            assert!(status.success());
        };
        assert_restricted();
        temp_env::with_var(ALLOW_HOST_ENV, Some("npm:eslint"), assert_restricted);
    }

    /// Tool installs may only swap their own package's links. Other packages,
    /// foreign symlinks and plain files must survive an install.
    #[cfg(unix)]
    #[test]
    fn linking_never_replaces_commands_omg_does_not_manage() {
        let temp = tempfile::tempdir().expect("temp directory");
        let tools_dir = temp.path().join("tools");
        let bin_dir = temp.path().join("bin");
        let install_dir = tools_dir.join("cargo").join("fake-tool");
        fs::create_dir_all(install_dir.join("bin")).expect("install fixture");

        #[cfg(unix)]
        let executable = |path: &Path, contents: &[u8]| {
            use std::os::unix::fs::PermissionsExt;
            fs::write(path, contents).expect("binary fixture");
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))
                .expect("binary permissions");
        };
        #[cfg(not(unix))]
        let executable = |path: &Path, contents: &[u8]| {
            fs::write(path, contents).expect("binary fixture");
        };

        // A previous managed install's link, a foreign symlink, and a plain
        // user file all collide with binaries shipped by the new install.
        executable(&install_dir.join("bin").join("ours"), b"new");
        executable(&install_dir.join("bin").join("foreign"), b"new");
        executable(&install_dir.join("bin").join("userfile"), b"new");
        executable(&install_dir.join("bin").join("fresh"), b"new");
        executable(&install_dir.join("bin").join("upgrade"), b"upgraded");

        let previous_install = tools_dir.join("cargo").join("previous");
        fs::create_dir_all(previous_install.join("bin")).expect("previous fixture");
        executable(&previous_install.join("bin").join("ours"), b"old");

        fs::create_dir_all(&bin_dir).expect("bin fixture");
        symlink(
            previous_install.join("bin").join("ours"),
            bin_dir.join("ours"),
        )
        .expect("managed link fixture");
        symlink(
            install_dir.join("bin").join("upgrade"),
            bin_dir.join("upgrade"),
        )
        .expect("same package link fixture");
        symlink("/etc/hostname", bin_dir.join("foreign")).expect("foreign link fixture");
        fs::write(bin_dir.join("userfile"), b"user data").expect("user file fixture");

        link_binaries(&install_dir, &bin_dir, false).expect("linking");

        // Another managed package owns this name and must survive installation.
        assert_eq!(
            fs::read_link(bin_dir.join("ours")).expect("other package link preserved"),
            previous_install.join("bin").join("ours")
        );
        // Foreign symlink and user file: untouched.
        assert_eq!(
            fs::read_link(bin_dir.join("foreign")).expect("foreign link preserved"),
            PathBuf::from("/etc/hostname")
        );
        assert_eq!(
            fs::read(bin_dir.join("userfile")).expect("user file preserved"),
            b"user data"
        );
        // Unclaimed names still link.
        assert_eq!(
            fs::read_link(bin_dir.join("fresh")).expect("fresh link created"),
            install_dir.join("bin").join("fresh")
        );
        assert_eq!(
            fs::read(bin_dir.join("upgrade")).expect("same package upgrade available"),
            b"upgraded"
        );
    }

    #[cfg(unix)]
    #[test]
    fn link_replacement_requires_the_same_package_and_contained_target() {
        let temp = tempfile::tempdir().expect("temp directory");
        let install = temp.path().join("tools/cargo/package");
        let dest = temp.path().join("command");
        for (target, replaceable) in [
            (install.join("bin/command"), true),
            (install.join("../other/bin/command"), false),
            (temp.path().join("tools/npm/package/bin/command"), false),
        ] {
            symlink(target, &dest).expect("link fixture");
            assert_eq!(is_managed_link(&dest, &install), replaceable);
            fs::remove_file(&dest).expect("remove fixture");
        }
    }

    #[test]
    fn installed_names_resolve_flat_and_legacy_registry_layouts() {
        let temp = tempfile::tempdir().expect("temp directory");
        let tools = temp.path();
        for path in [
            "go/github.com/rakyll/hey/bin",
            "cargo/diesel_cli/bin",
            "go/glow/bin",
            "cargo/custom-tool/bin",
        ] {
            fs::create_dir_all(tools.join(path)).expect("tool fixture");
        }

        let names = installed_tool_names_in(tools).expect("installed names");

        assert!(names.contains(&"hey".to_string()));
        assert!(names.contains(&"diesel".to_string()));
        assert!(names.contains(&"glow".to_string()));
        assert!(names.contains(&"custom-tool".to_string()));
        assert!(!names.contains(&"github.com".to_string()));
        assert!(!names.contains(&"diesel_cli".to_string()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reviewed_go_tool_publishes_payload_and_receipts() -> Result<()> {
        let (fixture, advisories) =
            crate::runtimes::tool_artifacts::managed_go_publication_fixture()?;
        let tools = fixture.path().join("tools");
        let bin = fixture.path().join("bin");
        fs::create_dir(&bin)?;
        install_managed_with_advisories(
            "go",
            "example.com/tool@v1.2.3",
            "fixture-tool",
            &tools,
            &bin,
            advisories,
            crate::runtimes::security::RuntimeSecurity::fixture(),
        )
        .await?;

        let destination = tools.join("go/fixture-tool");
        let launcher = bin.join("fixture-tool");
        let installed_binary = destination.join("bin/fixture-tool");
        let advisory_receipt = destination.join(".omg-package-advisory-review.json");
        assert_eq!(fs::read_link(&launcher)?, installed_binary);
        let launcher_bytes = fs::read(launcher)?;
        assert_eq!(launcher_bytes, b"#!/bin/sh\necho reviewed-tool-success\n");
        assert!(advisory_receipt.is_file());
        assert!(destination.join(".omg-security-receipt.json").is_file());
        assert_eq!(fs::read_dir(tools.join("go"))?.count(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_tool_reports_success_only_after_activation() -> Result<()> {
        const NAME: &str = "cli::tool::tests::managed_tool_reports_success_only_after_activation";
        const CASE: &str = "OMG_TEST_TOOL_ACTIVATION_OUTPUT";
        if let Ok(case) = std::env::var(CASE) {
            let (fixture, advisories) =
                crate::runtimes::tool_artifacts::managed_go_publication_fixture()?;
            let bin = fixture.path().join("bin");
            let expect_success = case == "available";
            if expect_success {
                fs::create_dir(&bin)?;
            } else {
                fs::write(&bin, b"keep this entry")?;
            }
            let result = install_managed_with_advisories(
                "go",
                "example.com/tool@v1.2.3",
                "fixture-tool",
                &fixture.path().join("tools"),
                &bin,
                advisories,
                crate::runtimes::security::RuntimeSecurity::fixture(),
            )
            .await;
            if expect_success {
                result?;
                assert!(bin.join("fixture-tool").is_file());
            } else {
                let error = result.expect_err("a file cannot contain a command symlink");
                assert!(
                    format!("{error:#}").contains("Failed to symlink binary"),
                    "{error:#}"
                );
                assert_eq!(fs::read(&bin)?, b"keep this entry");
                assert!(!fixture.path().join("tools/go/fixture-tool").exists());
            }
            return Ok(());
        }

        for (case, expect_success) in [("available", true), ("blocked", false)] {
            let mut command = tokio::process::Command::new(std::env::current_exe()?);
            command
                .args(["--exact", NAME, "--nocapture"])
                .env(CASE, case)
                .kill_on_drop(true);
            let output = tokio::time::timeout(std::time::Duration::from_secs(20), command.output())
                .await??;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{stderr}"
            );
            assert_eq!(
                stdout.contains("Installation successful"),
                expect_success,
                "{stdout}"
            );
            if expect_success {
                let linked = stdout
                    .find("Linked fixture-tool")
                    .context("missing launcher announcement")?;
                let success = stdout
                    .find("Installation successful")
                    .context("missing success announcement")?;
                assert!(linked < success, "{stdout}");
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_tool_receipt_write_preserves_previous_install() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = tempfile::tempdir()?;
        let tools = fixture.path().join("tools");
        let bin = fixture.path().join("bin");
        let previous = tools.join("npm/fixture-tool/bin/fixture-tool");
        fs::create_dir_all(previous.parent().context("previous tool directory")?)?;
        fs::write(&previous, b"previous tool fixture")?;
        fs::create_dir(&bin)?;
        symlink(&previous, bin.join("fixture-tool"))?;

        let npm = fixture.path().join("npm");
        let script = br#"#!/bin/sh
set -eu
fixture=$(dirname "$0")
case "$1" in
  install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
  ci)
    mkdir -p "$3/node_modules/.bin" "$3/node_modules/fixture-tool" "$3/.omg-security-receipt.json"
    printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
    printf '#!/bin/sh\nexit 0\n' > "$3/node_modules/.bin/fixture-tool"
    chmod 755 "$3/node_modules/.bin/fixture-tool"
    ;;
  audit)
    test -f "$4/node_modules/.bin/fixture-tool"
    printf verified > "$fixture/verified"
    ;;
  *) exit 1 ;;
esac
"#;
        fs::write(&npm, script)?;
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755))?;
        prepare_managed_npm_fixture(&tools, &npm);

        let error = install_managed_fixture("npm", "fixture-tool", "fixture-tool", &tools, &bin)
            .await
            .expect_err("receipt write failure must stop publication");
        let diagnostic = format!("{error:#}");
        let refused_receipt = diagnostic.contains("Write tool security receipt");
        assert!(refused_receipt, "{diagnostic}");
        assert_eq!(fs::read(fixture.path().join("verified"))?, b"verified");
        assert_eq!(fs::read_link(bin.join("fixture-tool"))?, previous);
        let unchanged_launcher = fs::read(bin.join("fixture-tool"))?;
        assert_eq!(unchanged_launcher, b"previous tool fixture");
        assert_eq!(fs::read_dir(tools.join("npm"))?.count(), 1);
        Ok(())
    }

    /// W4-A-01 regression: a failed install must leave the previously working
    /// tool in place and runnable instead of deleting it before reinstalling.
    #[tokio::test]
    async fn failed_install_keeps_previous_tool_intact_and_runnable() {
        let temp = tempfile::tempdir().expect("temp directory");
        let tools_dir = temp.path().join("tools");
        let bin_dir = temp.path().join("bin");
        let install_dir = tools_dir.join("cargo").join("fake-tool");
        fs::create_dir_all(install_dir.join("bin")).expect("tool fixture");
        let tool_binary = install_dir.join("bin").join("fake-tool");
        fs::write(&tool_binary, "#!/bin/sh\necho previous-tool-ok\n").expect("tool fixture");
        let manager = temp.path().join("failing-cargo");
        fs::write(
            &manager,
            b"#!/bin/sh\necho controlled Cargo metadata failure >&2\nexit 77\n",
        )
        .expect("controlled failing manager");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tool_binary, fs::Permissions::from_mode(0o755))
                .expect("tool fixture");
            fs::set_permissions(&manager, fs::Permissions::from_mode(0o755))
                .expect("manager executable");
            prepare_managed_registry_fixture(
                &tools_dir,
                "rust",
                &[("cargo", manager.as_path()), ("rustc", manager.as_path())],
            );
        }

        let error = install_managed(
            "cargo",
            "omg-definitely-not-a-real-crate-000",
            "fake-tool",
            &tools_dir,
            &bin_dir,
        )
        .await
        .expect_err("installing a nonexistent crate must fail");
        let diagnostic = error.to_string();
        let metadata_resolution = diagnostic.contains("Cargo metadata resolution");
        let resolver_stderr = diagnostic.contains("controlled Cargo metadata failure");
        assert!(metadata_resolution && resolver_stderr, "{diagnostic}");

        // The previous install survived the failed update...
        assert!(
            install_dir.is_dir(),
            "previous install must survive a failed update"
        );
        assert!(
            tool_binary.is_file(),
            "previous tool binary must survive a failed update"
        );
        // ...no staging/backup leftovers remain...
        let leftovers: Vec<std::path::PathBuf> = fs::read_dir(tools_dir.join("cargo"))
            .expect("manager dir")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".fake-tool."))
            })
            .collect();
        assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
        // ...and the tool is still runnable.
        #[cfg(unix)]
        {
            let output = Command::new(&tool_binary)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("run previous tool");
            assert!(output.status.success(), "previous tool must still run");
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("previous-tool-ok"),
                "unexpected output: {:?}",
                output.stdout
            );
        }
    }

    #[serial_test::serial]
    #[test]
    fn remove_handles_scoped_npm_package_storage_dir() {
        let dir = tempfile::tempdir().expect("temp dir");
        let scoped_dir = dir.path().join("tools/npm/@acme__cli");
        fs::create_dir_all(&scoped_dir).expect("create scoped npm dir");
        let data_dir = dir.path().to_path_buf();
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
            ],
            || {
                tokio::runtime::Runtime::new()
                    .expect("tokio runtime")
                    .block_on(remove("@acme/cli"))
                    .expect("scoped npm tool stored as @acme__cli must be removable");
            },
        );
        assert!(
            !scoped_dir.exists(),
            "scoped npm install directory must be deleted"
        );
    }

    #[test]
    fn staging_guard_and_promotion_rollback_cover_error_branches() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x").expect("seed file");
        drop(StagingDirGuard::new(file));

        let install_dir = dir.path().join("install");
        let staging_dir = dir.path().join("staging");
        let backup = dir.path().join("backup");

        let err =
            promote_staged_install_with(&install_dir, &staging_dir, &backup, "demo", |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ))
            })
            .expect_err("first rename failure");
        assert!(err.to_string().contains("move previous install"));

        let mut step = 0usize;
        let err =
            promote_staged_install_with(&install_dir, &staging_dir, &backup, "demo", |_, _| {
                step += 1;
                if step == 1 {
                    Ok(())
                } else {
                    Err(std::io::Error::other("rename failed"))
                }
            })
            .expect_err("promote + rollback failure");
        assert!(
            err.to_string()
                .contains("failed to restore previous version")
        );

        let mut step = 0usize;
        let err =
            promote_staged_install_with(&install_dir, &staging_dir, &backup, "demo", |_, _| {
                step += 1;
                if step == 2 {
                    Err(std::io::Error::other("promote failed"))
                } else {
                    Ok(())
                }
            })
            .expect_err("promote failure with rollback ok");
        assert!(err.to_string().contains("Failed to promote staged install"));

        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let err = restore_backup_after_activation_failure(
            &backup,
            &install_dir,
            &bin_dir,
            anyhow::anyhow!("activation"),
        )
        .expect_err("missing backup fails restore");
        assert!(err.to_string().contains("could not be restored"));

        let ok_backup = dir.path().join("ok-backup");
        fs::create_dir_all(ok_backup.join("bin")).expect("ok backup");
        let err = restore_backup_after_activation_failure(
            &ok_backup,
            &install_dir,
            &bin_dir,
            anyhow::anyhow!("activation"),
        )
        .expect_err("restore ok returns activation context");
        assert!(err.to_string().contains("previous version restored"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let colliding_backup = dir.path().join("colliding-backup");
            let colliding_install = dir.path().join("colliding-install");
            fs::create_dir_all(colliding_backup.join("bin")).expect("colliding backup");
            let exe = colliding_backup.join("bin/clash");
            fs::write(&exe, b"#!/bin/sh\n").expect("exe");
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::write(bin_dir.join("clash"), b"user-owned").expect("user file");
            let err = restore_backup_after_activation_failure(
                &colliding_backup,
                &colliding_install,
                &bin_dir,
                anyhow::anyhow!("activation"),
            )
            .expect_err("colliding relink fails");
            assert!(err.to_string().contains("re-linking binaries failed"));
        }

        let tx_root = tempfile::tempdir().expect("tx root");
        let tx_tools = tx_root.path().join("tools");
        let tx_bin = tx_root.path().join("bin");
        fs::create_dir_all(tx_tools.join("cargo")).expect("cargo dir");
        fs::create_dir_all(&tx_bin).expect("tx bin");
        let tx_install = tx_tools.join("cargo/demo");
        let tx_staging = tx_tools.join("cargo/.demo.staging-1");
        fs::create_dir_all(&tx_staging).expect("tx staging");
        let mut guard1 = StagingDirGuard::new(tx_staging.clone());
        let pb = indicatif::ProgressBar::hidden();
        let fail_activate = || anyhow::bail!("activation boom");
        let err = promote_and_activate_managed_tool(
            &tx_tools,
            "cargo",
            "demo",
            &tx_install,
            &tx_staging,
            &tx_bin,
            true,
            &mut guard1,
            &pb,
            fail_activate,
        )
        .expect_err("missing previous install must fail promotion");
        assert!(err.to_string().contains("move previous install"));

        fs::create_dir_all(tx_install.join("bin")).expect("prev install");
        let mut guard2 = StagingDirGuard::new(tx_staging.clone());
        let err = promote_and_activate_managed_tool(
            &tx_tools,
            "cargo",
            "demo",
            &tx_install,
            &tx_staging,
            &tx_bin,
            true,
            &mut guard2,
            &pb,
            fail_activate,
        )
        .expect_err("activation failure with backup must restore previous version");
        assert!(err.to_string().contains("previous version restored"));
        assert!(tx_install.is_dir());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn remove_rejects_ambiguous_tool_and_update_covers_receipt_and_all_paths() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tools_dir = dir.path().join("tools");
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(tools_dir.join("cargo/dup-tool/bin")).expect("cargo dup");
        fs::create_dir_all(tools_dir.join("npm/dup-tool/bin")).expect("npm dup");
        fs::create_dir_all(&bin_dir).expect("bin dir");

        let err = remove_in("dup-tool", &tools_dir, &bin_dir)
            .await
            .expect_err("ambiguous tool must fail");
        assert!(err.to_string().contains("Ambiguous tool"));
        fs::create_dir_all(tools_dir.join("cargo/@acme/cli/bin")).expect("cargo scoped");
        fs::create_dir_all(tools_dir.join("npm/@acme__cli/bin")).expect("npm scoped");
        let err = remove_in("@acme/cli", &tools_dir, &bin_dir)
            .await
            .expect_err("ambiguous scoped tool across cargo and npm must fail");
        assert!(err.to_string().contains("refusing to delete all"));
        assert!(update("no-such-tool-wave2").await.is_err());
        assert!(
            run_install_managed(
                "unknown".into(),
                "demo".into(),
                "demo".into(),
                tools_dir.clone(),
                bin_dir.clone(),
            )
            .await
            .is_err()
        );

        let receipt_tools = tempfile::tempdir().expect("receipt tools");
        let rt = receipt_tools.path();
        assert_eq!(
            update_source(rt, "rg").expect("registry entry"),
            Some(("pacman".into(), "ripgrep".into()))
        );

        fs::create_dir_all(rt.join("cargo/dir-receipt/.omg-security-receipt.json"))
            .expect("dir receipt");
        assert!(update_source(rt, "dir-receipt").is_err());

        fs::create_dir_all(rt.join("cargo/bad-json/bin")).expect("bad json dir");
        fs::write(
            rt.join("cargo/bad-json/.omg-security-receipt.json"),
            b"not-json",
        )
        .expect("write bad json");
        assert!(update_source(rt, "bad-json").is_err());

        fs::create_dir_all(rt.join("cargo/bad-mgr/bin")).expect("bad mgr dir");
        fs::write(
            rt.join("cargo/bad-mgr/.omg-security-receipt.json"),
            br#"{"manager":"npm","package":"x"}"#,
        )
        .expect("write bad mgr");
        assert!(update_source(rt, "bad-mgr").is_err());

        fs::create_dir_all(rt.join("cargo/ok-cargo/bin")).expect("ok cargo dir");
        fs::write(
            rt.join("cargo/ok-cargo/.omg-security-receipt.json"),
            br#"{"manager":"cargo","package":"ok-cargo"}"#,
        )
        .expect("write ok cargo");
        assert_eq!(
            update_source(rt, "ok-cargo").expect("valid cargo receipt"),
            Some(("cargo".into(), "ok-cargo".into()))
        );

        fs::create_dir_all(rt.join("cargo/no-receipt/bin")).expect("no receipt dir");

        let err = update_in_dirs("all", rt, &bin_dir, |_, _, _, _, _| async {
            anyhow::bail!("synthetic installer failure")
        })
        .await
        .expect_err("update all must fail when tools fail");
        assert!(err.to_string().contains("Failed to update"));

        let ok_installer = |_, _, _, _, _| async { Ok(()) };
        update_in_dirs("ok-cargo", rt, &bin_dir, ok_installer)
            .await
            .expect("single tool update succeeds");

        let err = update_in_dirs("no-receipt", rt, &bin_dir, ok_installer)
            .await
            .expect_err("tool without receipt must fail");
        assert!(
            err.to_string()
                .contains("automatic upgrade is not supported")
        );
    }
}
