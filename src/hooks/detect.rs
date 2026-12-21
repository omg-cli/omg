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
    engines: Option<PackagePins>,
    volta: Option<PackagePins>,
}

#[derive(Deserialize)]
struct PackagePins {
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

#[cfg(test)]
pub(super) fn read_pin_file(path: &Path) -> Result<Option<String>> {
    read_pin_file_checked(path, false, crate::config::mise_config::current_euid())
}

fn read_pin_file_checked(path: &Path, is_ancestor: bool, euid: u32) -> Result<Option<String>> {
    let result = if is_ancestor {
        crate::config::mise_env::read_trusted_ancestor_file(path, euid)
    } else {
        crate::config::mise_env::read_bounded_regular_file(path)
    };
    result.with_context(|| format!("Failed to read version pin file {}", path.display()))
}

fn parse_package_json_file(
    path: &Path,
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(path, is_ancestor, euid)? else {
        return Ok(());
    };
    let pkg: PackageJsonVersions = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    // Dedicated pins win, then engines, with Volta as a per-runtime fallback.
    for pins in [pkg.engines, pkg.volta].into_iter().flatten() {
        for (runtime, value) in [("node", pins.node), ("bun", pins.bun)] {
            if let Some(version) = value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                versions
                    .entry(runtime.to_owned())
                    .or_insert_with(|| version.to_owned());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn parse_tool_versions_file(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    parse_tool_versions_file_checked(
        file_path,
        versions,
        false,
        crate::config::mise_config::current_euid(),
    )
}

fn parse_tool_versions_file_checked(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
        return Ok(());
    };
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let (Some(rt_part), Some(ver_part)) = (parts.next(), parts.next()) else {
            continue;
        };
        let rt = normalize_runtime_name(rt_part);
        versions.entry(rt).or_insert_with(|| ver_part.to_string());
    }
    Ok(())
}

fn parse_rust_toolchain_file(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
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

#[cfg(test)]
pub(super) fn parse_go_mod_file(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    parse_go_mod_file_checked(
        file_path,
        runtime,
        versions,
        false,
        crate::config::mise_config::current_euid(),
    )
}

fn parse_go_mod_file_checked(
    file_path: &Path,
    runtime: &str,
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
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
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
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
#[cfg(test)]
pub(super) fn parse_global_json_file(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
) -> Result<()> {
    parse_global_json_file_checked(
        file_path,
        versions,
        false,
        crate::config::mise_config::current_euid(),
    )
}

fn parse_global_json_file_checked(
    file_path: &Path,
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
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
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    let Some(content) = read_pin_file_checked(file_path, is_ancestor, euid)? else {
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
    versions: &mut HashMap<String, String>,
    is_ancestor: bool,
    euid: u32,
) -> Result<()> {
    match filename {
        ".tool-versions" => {
            parse_tool_versions_file_checked(file_path, versions, is_ancestor, euid)?;
        }
        "global.json" => parse_global_json_file_checked(file_path, versions, is_ancestor, euid)?,
        "rust-toolchain" | "rust-toolchain.toml" => {
            parse_rust_toolchain_file(file_path, runtime, versions, is_ancestor, euid)?;
        }
        "package.json" => parse_package_json_file(file_path, versions, is_ancestor, euid)?,
        "go.mod" => parse_go_mod_file_checked(file_path, runtime, versions, is_ancestor, euid)?,
        "pyproject.toml" => {
            parse_pyproject_requires_python(file_path, versions, is_ancestor, euid)?;
        }
        _ => parse_simple_version_file(file_path, runtime, versions, is_ancestor, euid)?,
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
    let euid = crate::config::mise_config::current_euid();
    let mut mise_documents_read = 0;
    let mut versions = HashMap::new();
    for (depth, dir) in start.ancestors().enumerate() {
        let is_ancestor = depth > 0;
        let trusted = if is_ancestor {
            crate::config::mise_config::is_trusted_config_dir(dir, euid)
        } else {
            crate::config::mise_config::is_trusted_start_dir(dir, euid)
        };
        if !trusted {
            break;
        }
        let reject_bad_pin = depth == 0 && policy == PinPolicy::Explicit;
        for (filename, runtime) in VERSION_FILES {
            // Multi-runtime files may supply other pins even when a tool is named "multi".
            if *runtime != "multi" && versions.contains_key(*runtime) {
                continue;
            }

            let file_path = dir.join(filename);
            // Parsers finish fallible reads and validation before inserting pins.
            if let Err(error) = try_parse_version_file(
                filename,
                &file_path,
                runtime,
                &mut versions,
                is_ancestor,
                euid,
            ) {
                if reject_bad_pin {
                    return Err(error);
                }
                tracing::warn!(
                    "Ignoring invalid runtime pin {}: {error:#}",
                    file_path.display()
                );
            }
        }

        // Each directory's dedicated pins win over its mise layers. Processing
        // directories nearest-first also preserves child mise pins over parent
        // dedicated files, while aliases are merged inside the layer resolver.
        match crate::config::mise_config::load_directory_checked(dir, selection, is_ancestor, euid)
        {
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
    }

    Ok(versions)
}

#[cfg(all(test, unix))]
mod ancestor_trust_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn detect_versions_stops_at_world_writable_sticky_ancestor() {
        let root = tempfile::tempdir().expect("temp dir");
        let sticky_parent = root.path().join("shared_tmp");
        fs::create_dir(&sticky_parent).expect("create sticky parent");
        fs::write(sticky_parent.join(".node-version"), "18.0.0\n").expect("write parent pin");
        fs::write(sticky_parent.join("mise.toml"), "[tools]\ngo = '1.22.0'\n")
            .expect("write parent mise.toml");
        fs::set_permissions(&sticky_parent, fs::Permissions::from_mode(0o1777))
            .expect("chmod sticky parent");

        let child = sticky_parent.join("project");
        fs::create_dir(&child).expect("create child");
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).expect("chmod child");
        fs::write(child.join(".python-version"), "3.12.0\n").expect("write child pin");

        let pins = detect_versions(&child).expect("detect versions in child");
        assert_eq!(pins.get("python").map(String::as_str), Some("3.12.0"));
        assert!(
            !pins.contains_key("node"),
            "must not inherit .node-version from 0o1777 parent"
        );
        assert!(
            !pins.contains_key("go"),
            "must not inherit mise.toml from 0o1777 parent"
        );
    }

    #[test]
    fn empty_rust_toolchain_channel_fails_and_hook_warns_on_bad_pin() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(
            dir.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"   \"\n",
        )
        .expect("write empty rust channel");
        assert!(detect_versions(dir.path()).is_err());

        let subscriber = tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .finish();
        let pins =
            tracing::subscriber::with_default(subscriber, || detect_versions_for_hook(dir.path()));
        assert!(pins.is_empty());
    }
}
