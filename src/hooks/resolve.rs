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
                let Some(path) = resolve_version_bin_dir(
                    data_dir,
                    runtime,
                    version.trim_start_matches('v'),
                    "",
                )?
                else {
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
                let bin_dir = version_dir.join("bin");
                if !crate::runtimes::common::is_trusted_runtime_bin_dir(&bin_dir) {
                    continue;
                }
                bin_dir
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

        paths.push((runtime.clone(), bin_path));
    }

    // Keep PATH ordering deterministic across shell prompts regardless of
    // HashMap iteration order.
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(paths)
}

pub(super) fn resolve_node_bin_path(data_dir: &Path, version: &str) -> Result<Option<PathBuf>> {
    let normalized = version.trim_start_matches('v');
    if let Some(path) = resolve_version_bin_dir(data_dir, "node", normalized, "bin")? {
        return Ok(Some(path));
    }

    nvm_node_bin(normalized)
}

/// Resolve `<data_dir>/versions/<runtime>/<version>[/<bin_subdir>]` first by
/// exact validated lookup and then by the newest installed semver match.
fn resolve_version_bin_dir(
    data_dir: &Path,
    runtime: &str,
    request: &str,
    bin_subdir: &str,
) -> Result<Option<PathBuf>> {
    let versions_dir = data_dir.join("versions").join(runtime);
    if let Some(path) = validated_version_bin_dir(&versions_dir, request, bin_subdir, true) {
        return Ok(Some(path));
    }

    let Some(resolved) = resolve_installed_version_req(&versions_dir, request)? else {
        return Ok(None);
    };
    // `resolve_installed_version_req` already verified `is_valid_version_dir`
    // on the winning entry; only re-check syntax and bin directory trust.
    Ok(validated_version_bin_dir(
        &versions_dir,
        &resolved,
        bin_subdir,
        false,
    ))
}

fn validated_version_bin_dir(
    versions_dir: &Path,
    version: &str,
    bin_subdir: &str,
    check_version_dir: bool,
) -> Option<PathBuf> {
    crate::core::security::validate_runtime_version(version).ok()?;
    let version_dir = versions_dir.join(version);
    if check_version_dir && !crate::runtimes::common::is_valid_version_dir(&version_dir) {
        return None;
    }
    let path = if bin_subdir.is_empty() {
        version_dir
    } else {
        version_dir.join(bin_subdir)
    };
    crate::runtimes::common::is_trusted_runtime_bin_dir(&path).then_some(path)
}

/// Resolve a canonical runtime's raw request to an installed version `bin`
/// directory.
///
/// One generic resolver for the runtimes whose pins come straight from
/// repo-supplied files: the request is mapped onto
/// `<data_dir>/versions/<runtime>/<version>/bin` (or `usr/bin` for Swift),
/// first by a safe exact lookup and then by the newest installed semver match.
/// Nothing that fails validation or does not exist is ever returned.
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

    let bin_subdir = if runtime == "swift" { "usr/bin" } else { "bin" };
    resolve_version_bin_dir(data_dir, runtime, &request, bin_subdir)
}

/// Resolve `<data_dir>/versions/<runtime>/<version>[/<bin_subdir>]` for tests
/// that assert direct version-directory validation and layout handling.
#[cfg(test)]
pub(super) fn validated_runtime_bin_dir(
    data_dir: &Path,
    runtime: &str,
    version: &str,
) -> Option<PathBuf> {
    let versions_dir = data_dir.join("versions").join(runtime);
    let bin_subdir = match runtime {
        "bun" | "dotnet" => "",
        "swift" => "usr/bin",
        _ => "bin",
    };
    validated_version_bin_dir(&versions_dir, version, bin_subdir, true)
}

pub(super) fn resolve_installed_version_req(
    versions_dir: &Path,
    req: &str,
) -> Result<Option<String>> {
    let raw = req.trim();
    let exact = Version::parse(raw.strip_prefix('v').unwrap_or(raw)).ok();
    let Some(req) = normalize_version_req(raw) else {
        return Ok(None);
    };
    let mut newest: Option<(Version, String)> = None;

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
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "current" || !crate::runtimes::common::is_valid_version_dir(&entry.path()) {
            continue;
        }
        let ver_str = name.strip_prefix('v').unwrap_or(&name);
        let Ok(version) = Version::parse(ver_str) else {
            continue;
        };
        if exact
            .as_ref()
            .map_or_else(|| req.matches(&version), |pin| pin == &version)
            && newest
                .as_ref()
                .is_none_or(|(best, dir)| version > *best || (version == *best && name < *dir))
        {
            newest = Some((version, name));
        }
    }

    Ok(newest.map(|(_, name)| name))
}

pub(crate) fn normalize_version_req(value: &str) -> Option<VersionReq> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);

    if trimmed == "0" {
        return VersionReq::parse("0.*").ok();
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return VersionReq::parse(&format!("^{trimmed}.0.0")).ok();
    }

    // Bare full pins, including prereleases, must never acquire the implicit
    // caret range used by VersionReq when the requested install is missing.
    if Version::parse(trimmed).is_ok() {
        return VersionReq::parse(&format!("={trimmed}")).ok();
    }
    if trimmed.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return VersionReq::parse(&format!("~{trimmed}.0")).ok();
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

pub(super) fn nvm_node_bin(version: &str) -> Result<Option<PathBuf>> {
    let nvm_dir = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")));
    nvm_node_bin_in(nvm_dir, version)
}

fn nvm_node_bin_in(nvm_dir: Option<PathBuf>, version: &str) -> Result<Option<PathBuf>> {
    let Some(nvm_dir) = nvm_dir else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(&nvm_dir, version)? {
        Some(alias) => alias,
        None => version.to_string(),
    };
    let normalized = resolved.trim_start_matches('v');

    // `version` originates from repo-supplied pin files. Validate before using
    // it as a path component so a hostile pin like `../../evil/bin` cannot
    // escape the nvm versions tree onto PATH.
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

#[cfg(test)]
mod version_request_tests {
    use super::*;

    #[test]
    fn exact_pin_preserves_build_metadata() {
        let versions = tempfile::tempdir().expect("tempdir");
        let other = versions.path().join("1.2.3+other");
        fs::create_dir(&other).expect("create other");
        fs::write(other.join(".omg-install-complete"), b"1.2.3+other\n").expect("mark other");
        assert_eq!(
            resolve_installed_version_req(versions.path(), "1.2.3+requested").expect("resolve"),
            None
        );
        let requested = versions.path().join("v1.2.3+requested");
        fs::create_dir(&requested).expect("create requested");
        fs::write(
            requested.join(".omg-install-complete"),
            b"1.2.3+requested\n",
        )
        .expect("mark requested");
        assert_eq!(
            resolve_installed_version_req(versions.path(), "1.2.3+requested").expect("resolve"),
            Some("v1.2.3+requested".to_owned())
        );
    }

    #[test]
    fn normalize_version_req_handles_blank_and_comma_ranges() {
        assert!(normalize_version_req("   ").is_none());
        let req = normalize_version_req(">=3.10, <3.12").expect("comma range");
        assert!(req.matches(&Version::new(3, 11, 0)));
        assert!(!req.matches(&Version::new(3, 12, 0)));
    }

    #[test]
    fn resolve_installed_version_req_errors_when_versions_dir_is_a_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let not_a_dir = dir.path().join("versions");
        fs::write(&not_a_dir, b"not a directory").expect("write file");
        assert!(resolve_installed_version_req(&not_a_dir, "^20").is_err());
    }

    #[test]
    fn selected_runtime_paths_cover_flat_rust_and_registry_tools() {
        let data = tempfile::tempdir().expect("tempdir");

        // Flat runtime semver range match and miss.
        let bun_v = data.path().join("versions/bun/1.2.0");
        fs::create_dir_all(&bun_v).expect("create bun");
        fs::write(bun_v.join(".omg-install-complete"), b"1.2.0\n").expect("mark bun");
        assert_eq!(
            resolve_version_bin_dir(data.path(), "bun", "1.2", "").expect("bun range"),
            Some(bun_v)
        );
        assert_eq!(
            resolve_version_bin_dir(data.path(), "bun", "9.9", "").expect("bun miss"),
            None
        );

        // Registry tool installed vs missing, plus invalid rust & missing bun.
        let rg_bin = data.path().join("versions/ripgrep/14.1.0/bin");
        fs::create_dir_all(&rg_bin).expect("create rg");
        fs::write(
            data.path()
                .join("versions/ripgrep/14.1.0/.omg-install-complete"),
            b"14.1.0\n",
        )
        .expect("mark rg");

        // Rust toolchain with valid version dir but missing bin/ is skipped.
        let rust_spec = RustToolchainSpec::parse("1.80.0").expect("valid rust spec");
        let rust_v = data.path().join("versions/rust").join(rust_spec.name());
        fs::create_dir_all(&rust_v).expect("create rust version dir");
        fs::write(rust_v.join(".omg-install-complete"), b"1.80.0\n").expect("mark rust");

        let versions = HashMap::from([
            ("bun".to_owned(), "9.9.9".to_owned()),
            ("rust".to_owned(), "1.80.0".to_owned()),
            ("ripgrep".to_owned(), "14.1.0".to_owned()),
            ("fd".to_owned(), "9.9.9".to_owned()),
        ]);
        let selected = selected_runtime_paths_in(data.path(), &versions).expect("select paths");
        assert_eq!(selected, vec![("ripgrep".to_owned(), rg_bin)]);

        // Invalid rust spec is skipped; installed bun and rust with bin/ are selected.
        let rust_bin = rust_v.join("bin");
        fs::create_dir_all(&rust_bin).expect("create rust bin");
        let invalid_rust = HashMap::from([("rust".to_owned(), String::new())]);
        assert!(
            selected_runtime_paths_in(data.path(), &invalid_rust)
                .expect("invalid rust")
                .is_empty()
        );
        let installed = HashMap::from([
            ("bun".to_owned(), "1.2.0".to_owned()),
            ("rust".to_owned(), "1.80.0".to_owned()),
        ]);
        let selected_installed =
            selected_runtime_paths_in(data.path(), &installed).expect("select installed");
        assert_eq!(
            selected_installed,
            vec![
                ("bun".to_owned(), data.path().join("versions/bun/1.2.0")),
                ("rust".to_owned(), rust_bin),
            ]
        );

        // Unreadable flat runtime versions directory propagates error.
        let bad_data = tempfile::tempdir().expect("bad tempdir");
        fs::create_dir_all(bad_data.path().join("versions")).expect("create versions");
        fs::write(bad_data.path().join("versions/bun"), b"not a dir").expect("write bun file");
        let bun_err = HashMap::from([("bun".to_owned(), "1.2.0".to_owned())]);
        assert!(selected_runtime_paths_in(bad_data.path(), &bun_err).is_err());

        assert_eq!(
            nvm_node_bin_in(None, "20.0.0").expect("missing nvm dir"),
            None
        );
    }
}
