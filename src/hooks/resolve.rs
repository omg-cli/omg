//! Runtime PATH resolution and semver matching for detected version pins.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use semver::{Version, VersionReq};

use crate::core::paths;
use crate::runtimes::rust::RustToolchainSpec;

/// Build PATH additions for detected versions
pub fn build_path_additions<S: std::hash::BuildHasher>(
    versions: &HashMap<String, String, S>,
) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for (runtime, bin_path) in selected_runtime_paths(versions)? {
        match crate::runtimes::security::require_selected_path(&runtime, &bin_path) {
            Ok(_admission) => paths.push(bin_path.display().to_string()),
            Err(error) => eprintln!(
                "omg: {} advisory review required: {}; run omg use {} <version> to refresh and review",
                runtime,
                crate::cli::style::sanitize_terminal_text(&format!("{error:#}")),
                runtime
            ),
        }
    }
    Ok(paths)
}

pub(crate) fn selected_runtime_paths<S: std::hash::BuildHasher>(
    versions: &HashMap<String, String, S>,
) -> Result<Vec<(String, PathBuf)>> {
    selected_runtime_paths_in(&paths::data_dir(), versions)
}

pub(super) fn selected_runtime_paths_in<S: std::hash::BuildHasher>(
    data_dir: &Path,
    versions: &HashMap<String, String, S>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut paths = Vec::new();

    for (runtime, version) in versions {
        let bin_path = match runtime.as_str() {
            "node" => {
                let Some(path) = resolve_node_bin_path(data_dir, version)? else {
                    continue;
                };
                path
            }
            // SECURITY: repo-supplied version files (.python-version, .go-version,
            // .ruby-version, .java-version, .tool-versions) are untrusted input.
            // Validate before using as a path component so a hostile pin like
            // `../../evil/bin` can never traverse out of the versions tree and
            // place an attacker-created directory on the shell's PATH.
            "python" | "go" | "ruby" | "java" | "pi" | "deno" | "zig" | "erlang" | "php"
            | "swift" => {
                let Some(path) = resolve_runtime_bin_dir(data_dir, runtime, version)? else {
                    continue;
                };
                path
            }
            // Bun and .NET SDKs install flat with their main binary at the
            // version root instead of a nested `bin/` directory.
            "bun" | "dotnet" => {
                let Some(path) = resolve_flat_runtime_bin_path(data_dir, runtime, version)? else {
                    continue;
                };
                path
            }
            "rust" => {
                let Some(toolchain) = RustToolchainSpec::parse(version).ok() else {
                    continue;
                };
                let version_dir = data_dir.join("versions/rust").join(toolchain.name());
                if !crate::runtimes::common::is_valid_version_dir(&version_dir) {
                    continue;
                }
                version_dir.join("bin")
            }
            // Registry tools share the generic `<versions>/<tool>/<version>/bin`
            // layout; resolution is validation-gated inside, like the
            // language runtimes above.
            other if crate::runtimes::tool_registry::is_registry_tool(other) => {
                let Some(path) = resolve_runtime_bin_dir(data_dir, other, version)? else {
                    continue;
                };
                path
            }
            _ => continue,
        };

        if crate::runtimes::common::is_trusted_runtime_bin_dir(&bin_path) {
            paths.push((runtime.clone(), bin_path));
        }
    }

    // Keep PATH ordering deterministic across shell prompts regardless of
    // HashMap iteration order.
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(paths)
}

pub(super) fn resolve_node_bin_path(data_dir: &Path, version: &str) -> Result<Option<PathBuf>> {
    let normalized = version.trim_start_matches('v');
    let versions_dir = data_dir.join("versions/node");
    if let Some(path) = node_version_bin_path(&versions_dir, normalized) {
        return Ok(Some(path));
    }

    if let Some(resolved) = resolve_installed_version_req(&versions_dir, normalized)?
        && let Some(path) = node_version_bin_path(&versions_dir, &resolved)
    {
        return Ok(Some(path));
    }

    nvm_node_bin(normalized)
}

fn resolve_flat_runtime_bin_path(
    data_dir: &Path,
    runtime: &str,
    version: &str,
) -> Result<Option<PathBuf>> {
    let normalized = version.trim_start_matches('v');
    let versions_dir = data_dir.join("versions").join(runtime);
    if let Some(path) = flat_version_bin_path(&versions_dir, normalized) {
        return Ok(Some(path));
    }

    if let Some(resolved) = resolve_installed_version_req(&versions_dir, normalized)?
        && let Some(path) = flat_version_bin_path(&versions_dir, &resolved)
    {
        return Ok(Some(path));
    }

    Ok(None)
}

fn flat_version_bin_path(versions_dir: &Path, version: &str) -> Option<PathBuf> {
    crate::core::security::validate_runtime_version(version).ok()?;
    let path = versions_dir.join(version);
    (crate::runtimes::common::is_valid_version_dir(&path)
        && crate::runtimes::common::is_trusted_runtime_bin_dir(&path))
    .then_some(path)
}

#[cfg(test)]
pub(super) fn bun_version_bin_path(versions_dir: &Path, version: &str) -> Option<PathBuf> {
    flat_version_bin_path(versions_dir, version)
}

#[cfg(test)]
pub(super) fn dotnet_version_bin_path(versions_dir: &Path, version: &str) -> Option<PathBuf> {
    flat_version_bin_path(versions_dir, version)
}

pub(super) fn node_version_bin_path(versions_dir: &Path, version: &str) -> Option<PathBuf> {
    crate::core::security::validate_runtime_version(version).ok()?;
    let version_dir = versions_dir.join(version);
    if !crate::runtimes::common::is_valid_version_dir(&version_dir) {
        return None;
    }
    let path = version_dir.join("bin");
    crate::runtimes::common::is_trusted_runtime_bin_dir(&path).then_some(path)
}

/// Resolve a canonical runtime's raw request to an installed version `bin`
/// directory.
///
/// One generic resolver for the runtimes whose pins come straight from
/// repo-supplied files: the request is mapped onto
/// `<data_dir>/versions/<runtime>/<version>/bin`, first by a safe exact
/// lookup and then by the newest installed semver match. Nothing that fails
/// validation or does not exist is ever returned.
pub(super) fn resolve_runtime_bin_dir(
    data_dir: &Path,
    runtime: &str,
    raw_request: &str,
) -> Result<Option<PathBuf>> {
    // Java installs by feature number: a request like `21.0` names the same
    // JDK `21` directory, while non-feature requests (for example `21.0.5`)
    // name nothing this runtime tree can contain. Fail soft in PATH
    // building: such a pin skips the runtime instead of failing the hook.
    let request = if runtime == "java" {
        match crate::runtimes::java::java_feature_number(raw_request) {
            Ok(feature) => feature,
            Err(_) => return Ok(None),
        }
    } else {
        raw_request.to_string()
    };

    // Safe exact lookup: the request itself must be a validated, existing
    // version directory before it may reach PATH.
    if let Some(path) = validated_runtime_bin_dir(data_dir, runtime, &request) {
        return Ok(Some(path));
    }

    let versions_dir = data_dir.join("versions").join(runtime);
    let Some(resolved) = resolve_installed_version_req(&versions_dir, &request)? else {
        return Ok(None);
    };
    Ok(validated_runtime_bin_dir(data_dir, runtime, &resolved))
}

/// Resolve `<data_dir>/versions/<runtime>/<version>/bin` for the runtimes whose
/// version pins come straight from repo-supplied files. The version string is
/// untrusted input and must pass [`validate_runtime_version`] before it may
/// become a path component; only an existing real directory is returned.
pub(super) fn validated_runtime_bin_dir(
    data_dir: &Path,
    runtime: &str,
    version: &str,
) -> Option<PathBuf> {
    crate::core::security::validate_runtime_version(version).ok()?;
    let version_dir = data_dir.join("versions").join(runtime).join(version);
    if !crate::runtimes::common::is_valid_version_dir(&version_dir) {
        return None;
    }
    let path = version_dir.join(if runtime == "swift" { "usr/bin" } else { "bin" });
    crate::runtimes::common::is_trusted_runtime_bin_dir(&path).then_some(path)
}

pub(super) fn resolve_installed_version_req(
    versions_dir: &Path,
    req: &str,
) -> Result<Option<String>> {
    let Some(req) = normalize_version_req(req) else {
        return Ok(None);
    };
    let mut candidates = Vec::new();

    let entries = match fs::read_dir(versions_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to read runtime versions directory {}",
                    versions_dir.display()
                )
            });
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read runtime versions directory {}",
                versions_dir.display()
            )
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "current" || !crate::runtimes::common::is_valid_version_dir(&entry.path()) {
            continue;
        }
        let ver_str = name.trim_start_matches('v');
        let Ok(version) = Version::parse(ver_str) else {
            continue;
        };
        if req.matches(&version) {
            candidates.push((version, ver_str.to_string()));
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(candidates.first().map(|(_, name)| name.clone()))
}

pub(super) fn normalize_version_req(value: &str) -> Option<VersionReq> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);

    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return VersionReq::parse(&format!("^{trimmed}.0.0")).ok();
    }

    if trimmed.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if !(1..=3).contains(&parts.len()) || parts.iter().any(|part| part.is_empty()) {
            return None;
        }
        let normalized = normalize_version_number(&parts);
        // A bare two-component request (`3.12`) is a compatible patch-range
        // pin (`~3.12.0`), not the exact patch-level `=3.12.0`; a full
        // three-component request stays exact.
        let op = if parts.len() == 2 { '~' } else { '=' };
        return VersionReq::parse(&format!("{op}{normalized}")).ok();
    }

    // Normalize whitespace-separated comparators without introducing duplicate
    // commas when the input already uses comma separators (e.g. `>=3.10, <3.12`).
    let normalized_req = if trimmed.contains(',') {
        trimmed
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(",")
    } else {
        trimmed.split_whitespace().collect::<Vec<_>>().join(",")
    };
    VersionReq::parse(&normalized_req).ok()
}

fn normalize_version_number(parts: &[&str]) -> String {
    let mut padded = parts.to_vec();
    while padded.len() < 3 {
        padded.push("0");
    }
    padded.join(".")
}

pub(super) fn nvm_node_bin(version: &str) -> Result<Option<PathBuf>> {
    let Some(nvm_dir) = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")))
    else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(&nvm_dir, version)? {
        Some(alias) => alias,
        None => version.to_string(),
    };
    let normalized = resolved.trim_start_matches('v');

    // SECURITY (audit sec14 F1): `version` originates from repo-supplied pin
    // files. Without validation a hostile pin like `../../evil/bin` escapes
    // the nvm versions tree and puts an attacker-controlled directory on the
    // spawned command's PATH. Same contract as validated_runtime_bin_dir.
    if crate::core::security::validate_runtime_version(normalized).is_err() {
        return Ok(None); // hostile pin: never place it on PATH
    }

    let bin_path = nvm_dir
        .join("versions/node")
        .join(format!("v{normalized}"))
        .join("bin");

    // Canonicalize and require the result to stay inside the nvm versions
    // tree even if symlinks redirect it.
    let canonical_base = nvm_dir
        .join("versions/node")
        .canonicalize()
        .unwrap_or_else(|_| nvm_dir.join("versions/node"));
    let Ok(canonical) = bin_path.canonicalize() else {
        return Ok(None);
    };
    if !canonical.starts_with(&canonical_base) {
        return Ok(None);
    }

    Ok(crate::runtimes::common::is_trusted_runtime_bin_dir(&bin_path).then_some(bin_path))
}

pub(super) fn resolve_nvm_alias(nvm_dir: &Path, alias: &str) -> Result<Option<String>> {
    match crate::core::runtime_resolver::resolve_nvm_alias(nvm_dir, alias) {
        Err(error) if error.is::<crate::core::runtime_resolver::NvmAliasRejection>() => Ok(None),
        result => result,
    }
}
