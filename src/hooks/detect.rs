//! Version pin file discovery and parsing across project directories.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::config::mise_tools::normalize_runtime_name;
use crate::runtimes::rust::RustManager;

/// Known version files and their corresponding runtime
const VERSION_FILES: &[(&str, &str)] = &[
    // Node.js
    (".node-version", "node"),
    (".nvmrc", "node"),
    // Python
    // Same-directory priority: `.python-version` is listed before
    // `pyproject.toml`, so `detect_versions` sees it first and the explicit
    // pin file wins over the weaker `[project] requires-python` specifier.
    (".python-version", "python"),
    ("pyproject.toml", "python"),
    // Ruby
    (".ruby-version", "ruby"),
    // PHP (phpenv convention)
    (".php-version", "php"),
    (".swift-version", "swift"),
    // Go
    (".go-version", "go"),
    ("go.mod", "go"),
    // Java
    (".java-version", "java"),
    // Bun
    (".bun-version", "bun"),
    // Deno
    (".deno-version", "deno"),
    (".dvmrc", "deno"),
    // Zig
    (".zig-version", "zig"),
    // .NET SDK pin (`global.json` carries `{ "sdk": { "version": "…" } }`).
    ("global.json", "dotnet"),
    // Rust
    ("rust-toolchain", "rust"),
    ("rust-toolchain.toml", "rust"),
    // Universal
    (".tool-versions", "multi"),
    ("package.json", "multi"),
];

#[derive(Deserialize)]
struct PackageJsonVersions {
    engines: Option<PackageEngines>,
    volta: Option<VoltaToolchain>,
}

#[derive(Deserialize)]
struct PackageEngines {
    node: Option<String>,
    bun: Option<String>,
}

#[derive(Deserialize)]
struct VoltaToolchain {
    node: Option<String>,
    bun: Option<String>,
}

#[derive(Deserialize)]
struct PyProjectToml {
    project: Option<PyProjectSection>,
}

#[derive(Deserialize)]
struct PyProjectSection {
    #[serde(rename = "requires-python")]
    requires_python: Option<String>,
}

pub(super) fn read_pin_file(path: &Path) -> Result<Option<String>> {
    crate::config::mise_env::read_bounded_regular_file(path)
        .with_context(|| format!("Failed to read version pin file {}", path.display()))
}

fn insert_non_empty(versions: &mut HashMap<String, String>, runtime: &str, value: Option<&str>) {
    if let Some(trimmed) = value.map(str::trim).filter(|s| !s.is_empty()) {
        versions.insert(runtime.to_string(), trimmed.to_string());
    }
}

fn read_package_json_versions(dir: &Path) -> Result<Option<HashMap<String, String>>> {
    let path = dir.join("package.json");
    let Some(content) = read_pin_file(&path)? else {
        return Ok(None);
    };
    let pkg: PackageJsonVersions = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    let mut versions = HashMap::new();

    // Process volta first (lower priority)
    if let Some(volta) = pkg.volta {
        insert_non_empty(&mut versions, "node", volta.node.as_deref());
        insert_non_empty(&mut versions, "bun", volta.bun.as_deref());
    }

    // Process engines second (higher priority - overwrites volta)
    if let Some(engines) = pkg.engines {
        insert_non_empty(&mut versions, "node", engines.node.as_deref());
        insert_non_empty(&mut versions, "bun", engines.bun.as_deref());
    }

    Ok((!versions.is_empty()).then_some(versions))
}

pub(super) fn parse_tool_versions_file(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("");
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (Some(rt_part), Some(ver_part)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        let rt = normalize_runtime_name(rt_part);
        let ver = (*ver_part).to_string();
        versions.entry(rt).or_insert(ver);
    }
    Ok(())
}

fn parse_rust_toolchain_file(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    let request = RustManager::parse_toolchain_content(file_path, &content)
        .with_context(|| format!("Failed to parse {}", file_path.display()))?;
    anyhow::ensure!(
        !request.channel.trim().is_empty(),
        "Rust toolchain channel must not be empty in {}",
        file_path.display()
    );
    versions.insert(runtime.to_string(), request.channel);
    Ok(())
}

pub(super) fn parse_go_mod_file(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    for line in content.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("go")
            && let Some(version) = parts.next()
        {
            versions.insert(runtime.to_string(), version.to_string());
            break;
        }
    }
    Ok(())
}

fn parse_pyproject_requires_python(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    let pyproject: PyProjectToml = toml::from_str(&content)
        .with_context(|| format!("Failed to parse {}", file_path.display()))?;
    // Keep the specifier raw (`>=3.12`, `~=3.12.1`, …): it is a version
    // request, not an exact pin, and the PATH resolver maps it against the
    // installed version tree.
    if let Some(requires_python) = pyproject
        .project
        .and_then(|project| project.requires_python)
        && !requires_python.trim().is_empty()
    {
        versions.insert("python".to_string(), requires_python);
    }
    Ok(())
}

/// Parse a .NET `global.json` SDK pin (`{ "sdk": { "version": "9.0.100" } }`).
/// Only the exact `sdk.version` string maps to a native install; roll-forward
/// policies stay out of scope rather than resolving to a surprise SDK.
pub(super) fn parse_global_json_file(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    let document: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", file_path.display()))?;
    if let Some(version) = document
        .get("sdk")
        .and_then(|sdk| sdk.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|version| !version.is_empty())
    {
        versions
            .entry("dotnet".to_string())
            .or_insert_with(|| version.to_owned());
    }
    Ok(())
}

fn parse_simple_version_file(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    let Some(content) = read_pin_file(file_path)? else {
        return Ok(());
    };
    let version = content.trim().trim_start_matches('v').to_string();
    if !version.is_empty() {
        versions.insert(runtime.to_string(), version);
    }
    Ok(())
}

fn try_parse_version_file(
    filename: &str,
    file_path: &Path,
    runtime: &str,
    dir: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    match filename {
        ".tool-versions" => parse_tool_versions_file(file_path, versions)?,
        "global.json" => parse_global_json_file(file_path, versions)?,
        "rust-toolchain" | "rust-toolchain.toml" => {
            parse_rust_toolchain_file(file_path, runtime, versions)?;
        }
        "package.json" => {
            if let Some(extra) = read_package_json_versions(dir)? {
                for (runtime, version) in extra {
                    versions
                        .entry(runtime)
                        .or_insert_with(|| version.trim().to_string());
                }
            }
        }
        "go.mod" => parse_go_mod_file(file_path, runtime, versions)?,
        "pyproject.toml" => parse_pyproject_requires_python(file_path, versions)?,
        _ => parse_simple_version_file(file_path, runtime, versions)?,
    }
    Ok(())
}

/// Detect version files in directory and parents
pub fn detect_versions(start: &Path) -> Result<HashMap<String, String>> {
    detect_versions_with_env(start, &mise_environment())
}

/// Get active versions for display
pub fn get_active_versions() -> Result<HashMap<String, String>> {
    let cwd = std::env::current_dir().context("Failed to get current directory")?;
    detect_versions(&cwd)
}

/// Continue applying valid pins when a shell prompt encounters a bad pin.
pub(super) fn detect_versions_for_hook(cwd: &Path) -> HashMap<String, String> {
    detect_version_pins(cwd, &mise_environment(), PinPolicy::ShellHook).unwrap_or_default()
}

fn mise_environment() -> HashMap<String, String> {
    std::env::var("MISE_ENV")
        .ok()
        .map(|value| ("MISE_ENV".to_owned(), value))
        .into_iter()
        .collect()
}

pub(super) fn detect_versions_with_env(
    start: &Path,
    selection: &HashMap<String, String>,
) -> Result<HashMap<String, String>> {
    detect_version_pins(start, selection, PinPolicy::Explicit)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinPolicy {
    Explicit,
    ShellHook,
}

fn detect_version_pins(
    start: &Path,
    selection: &HashMap<String, String>,
    policy: PinPolicy,
) -> Result<HashMap<String, String>> {
    let mut mise_documents_read = 0;
    let mut versions = HashMap::new();
    let mut current = Some(start.to_path_buf());
    let mut is_start_directory = true;

    while let Some(dir) = current {
        let reject_bad_pin = is_start_directory && policy == PinPolicy::Explicit;
        for (filename, runtime) in VERSION_FILES {
            if versions.contains_key(*runtime) {
                continue;
            }

            let file_path = dir.join(filename);
            if file_path.exists() {
                let previous_versions = versions.clone();
                if let Err(error) =
                    try_parse_version_file(filename, &file_path, runtime, &dir, &mut versions)
                {
                    versions = previous_versions;
                    if reject_bad_pin {
                        return Err(error);
                    }
                    tracing::warn!(
                        "Ignoring invalid runtime pin {}: {error:#}",
                        file_path.display()
                    );
                }
            }
        }

        // Each directory's dedicated pins win over its mise layers. Processing
        // directories nearest-first also preserves child mise pins over parent
        // dedicated files, while aliases are merged inside the layer resolver.
        match crate::config::mise_config::load_directory(&dir, selection) {
            Ok(documents) => {
                mise_documents_read += documents.len();
                if mise_documents_read > crate::config::mise_config::MAX_CONFIG_FILES {
                    if policy == PinPolicy::Explicit {
                        anyhow::bail!("Too many mise configuration files");
                    }
                    tracing::warn!(
                        "Stopped scanning runtime pins after reaching the mise configuration limit"
                    );
                    break;
                }
                for (runtime, version) in crate::config::mise_tools::native_pins(&documents) {
                    versions.entry(runtime).or_insert(version);
                }
            }
            Err(error) if reject_bad_pin => return Err(error),
            Err(error) => {
                tracing::warn!("Ignoring invalid mise pins in {}: {error:#}", dir.display());
            }
        }

        current = dir.parent().map(Path::to_path_buf);
        is_start_directory = false;
    }

    Ok(versions)
}
