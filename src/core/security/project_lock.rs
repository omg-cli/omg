//! Reads local package-manager locks without starting installers or scripts.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};

use super::npm;
use super::scan::SecurityAuditResult;
use super::vulnerability::{
    AssessmentUse, PackageAssessment, UnknownCoverage, VulnerabilitySource,
    validate_assessment_inventory,
};
use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

mod binary;
mod bun;
mod pnpm;
mod yarn;

const MANAGERS: [&str; 4] = ["bun", "pnpm", "yarn", "npm"];
pub(crate) const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const PNPM_WINDOWS_CONFIG_PATHS: [&str; 4] = [
    "pnpm/config/rc",
    "pnpm/config/config.yaml",
    "pnpm/rc",
    "pnpm/config.yaml",
];

/// Rejects duplicate JSON object keys (RFC 8259 §4, CWE-436) instead of
/// silently overwriting earlier entries during `BTreeMap` deserialization.
pub(crate) fn unique_map<'de, D, V>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: serde::Deserialize<'de>,
{
    struct UniqueMap<V>(std::marker::PhantomData<V>);

    impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map with unique keys")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                if entries.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate map key"));
                }
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

#[derive(serde::Deserialize)]
struct UniqueJsonObject(
    #[serde(deserialize_with = "unique_map")] BTreeMap<String, serde_json::Value>,
);

pub(crate) fn parse_unique_json_object(
    bytes: &[u8],
) -> std::result::Result<BTreeMap<String, serde_json::Value>, serde_json::Error> {
    serde_json::from_slice::<UniqueJsonObject>(bytes).map(|obj| obj.0)
}

/// Returns `true` when `text` contains a bare `\r` not followed by `\n`.
/// Rust's `str::lines()` does not split on bare `\r`, whereas YAML/JS parsers do (CWE-436).
pub(super) fn has_bare_cr(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
}

#[derive(Default)]
struct LockCoordinates {
    coordinates: BTreeSet<(String, String)>,
    incomplete: bool,
}

impl LockCoordinates {
    fn add(&mut self, name: &str, version: &str, public: bool) {
        if public
            && npm::registry_name(name)
            && version.len() <= 128
            && semver::Version::parse(version).is_ok_and(|parsed| parsed.to_string() == version)
        {
            self.coordinates
                .insert((name.to_owned(), version.to_owned()));
        } else {
            self.incomplete = true;
        }
    }
}

fn public_tarball(name: &str, version: &str, url: &str) -> bool {
    let basename = name.rsplit('/').next().unwrap_or_default();
    let raw = url.split_once('#').map_or(url, |(path, _)| path);
    [
        "https://registry.npmjs.org/",
        "https://registry.yarnpkg.com/",
    ]
    .into_iter()
    .any(|prefix| {
        raw.strip_prefix(prefix)
            .is_some_and(|path| path == format!("{name}/-/{basename}-{version}.tgz"))
    })
}

pub(crate) fn lock_names(manager: &str) -> Option<&'static [&'static str]> {
    match manager {
        "npm" => Some(&["npm-shrinkwrap.json", "package-lock.json"]),
        "pnpm" => Some(&["pnpm-lock.yaml"]),
        "yarn" => Some(&["yarn.lock"]),
        "bun" => Some(&["bun.lock", "bun.lockb"]),
        _ => None,
    }
}

pub(crate) fn metadata(root: &Path, names: &[&str]) -> Result<Option<Vec<u8>>> {
    for name in names {
        let path = root.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            result => ensure!(result?.is_file(), "Expected a regular project {name}"),
        }
        return npm::read_metadata(&path, MAX_METADATA_BYTES).map(Some);
    }
    Ok(None)
}

pub(super) fn valid_integrity(value: &str) -> bool {
    use base64::Engine as _;
    let Some((algorithm, encoded)) = value.split_once('-') else {
        return false;
    };
    let length: usize = match algorithm {
        "sha512" => 64,
        "sha384" => 48,
        "sha256" => 32,
        "sha1" => 20,
        _ => return false,
    };
    encoded.len() == length.div_ceil(3) * 4
        && base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .is_ok_and(|digest| digest.len() == length)
}

fn registry_option(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.starts_with("npm_config_")
        || key.starts_with("pnpm_config_")
        || key.starts_with("yarn_")
        || key.starts_with("bun_config_")
        || key.starts_with("bun_install")
        || key.starts_with("corepack_")
        || key.starts_with("git_config_")
        || matches!(
            key.as_str(),
            "bun_config"
                | "bun_options"
                | "bun_be_bun"
                | "node_options"
                | "node_extra_ca_certs"
                | "node_tls_reject_unauthorized"
                | "pnpm_workspace_dir"
                | "xdg_config_home"
                | "pnpm_home"
                | "git_ssh_command"
                | "ld_preload"
                | "dyld_insert_libraries"
        )
}

pub(crate) fn registry_environment_clean(command: &std::process::Command) -> bool {
    let mut removed = std::collections::BTreeSet::new();
    for (key, value) in command.get_envs() {
        let Some(key_str) = key.to_str() else {
            continue;
        };
        if value.is_none()
            || (key_str.eq_ignore_ascii_case("COREPACK_ENABLE_NETWORK")
                && value == Some(std::ffi::OsStr::new("0")))
        {
            // POSIX env var names are case-sensitive; removing or overriding a different case leaves the var set.
            #[cfg(unix)]
            removed.insert(key_str.to_owned());
            #[cfg(not(unix))]
            removed.insert(key_str.to_ascii_lowercase());
            continue;
        }
        let lower = key_str.to_ascii_lowercase();
        if registry_option(&lower)
            || matches!(
                lower.as_str(),
                "home" | "userprofile" | "localappdata" | "appdata"
            )
        {
            return false;
        }
    }
    !std::env::vars_os().any(|(key, _)| {
        key.to_str().is_some_and(|key| {
            let lower = key.to_ascii_lowercase();
            #[cfg(unix)]
            let is_removed = removed.contains(key);
            #[cfg(not(unix))]
            let is_removed = removed.contains(&lower);
            !is_removed && registry_option(&lower)
        })
    })
}

fn implicit_registry_is_public(root: &Path, manager: &str) -> bool {
    implicit_registry_is_public_with_home(root, manager, std::env::home_dir().as_deref())
}

fn implicit_registry_is_public_with_home(root: &Path, manager: &str, home: Option<&Path>) -> bool {
    if std::env::vars_os().any(|(key, _)| key.to_str().is_some_and(registry_option)) {
        return false;
    }
    let Some(home) = home else {
        return false;
    };
    let overrides = [
        ".npmrc",
        ".yarnrc",
        "bunfig.toml",
        ".pnpmfile.cjs",
        ".pnpmfile.mjs",
    ];
    let configured = |dir: &Path| {
        overrides.iter().any(|name| {
        !matches!(dir.join(name).symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    }) || !yarn_registry_is_default(dir) || !plain_pnpm_workspace(dir)
    };
    let absent = |path: &Path| matches!(path.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    if manager == "yarn" && root.ancestors().any(|dir| !absent(&dir.join(".env.yarn"))) {
        return false;
    }
    if manager == "bun"
        && root.ancestors().any(|dir| {
            [
                ".env",
                ".env.local",
                ".env.production",
                ".env.production.local",
                ".env.development",
                ".env.development.local",
                ".env.test",
                ".env.test.local",
            ]
            .iter()
            .any(|name| !absent(&dir.join(name)))
        })
    {
        return false;
    }
    !root.ancestors().any(configured)
        && !configured(home)
        && absent(&home.join(".bunfig.toml"))
        && [
            ".config/pnpm/rc",
            ".config/pnpm/config.yaml",
            "Library/Preferences/pnpm/rc",
            "Library/Preferences/pnpm/config.yaml",
        ]
        .iter()
        .all(|path| absent(&home.join(path)))
        && ["LOCALAPPDATA", "APPDATA"].iter().all(|var| {
            std::env::var_os(var).is_none_or(|base| {
                PNPM_WINDOWS_CONFIG_PATHS
                    .iter()
                    .all(|path| absent(&Path::new(&base).join(path)))
            })
        })
        && absent(Path::new("/etc/npmrc"))
        && absent(Path::new("/usr/local/etc/npmrc"))
}

fn is_plain_pnpm_workspace_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with(['&', '*']) {
        return false;
    }
    let Some(glob) = parse_workspace_glob(trimmed) else {
        return false;
    };
    glob.segments.iter().all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !matches!(component.as_str(), "node_modules" | "target")
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-*?".contains(&byte))
    })
}

fn plain_pnpm_workspace(directory: &Path) -> bool {
    let contents = match metadata(directory, &["pnpm-workspace.yaml"]) {
        Ok(None) => return true,
        Ok(Some(contents)) => contents,
        Err(_) => return false,
    };
    std::str::from_utf8(&contents).is_ok_and(|text| {
        if has_bare_cr(text) {
            return false;
        }
        let mut packages = false;
        text.lines().all(|line| {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                return true;
            }
            if line == "packages:" && !packages {
                packages = true;
                return true;
            }
            packages
                && line
                    .strip_prefix("  - ")
                    .is_some_and(is_plain_pnpm_workspace_pattern)
        })
    })
}

fn yarn_registry_is_default(directory: &Path) -> bool {
    let contents = match metadata(directory, &[".yarnrc.yml"]) {
        Ok(None) => return true,
        Ok(Some(contents)) => contents,
        Err(_) => return false,
    };
    std::str::from_utf8(&contents).is_ok_and(|text| {
        if has_bare_cr(text) {
            return false;
        }
        text.lines().all(|line| {
            let line = line.trim();
            line.is_empty()
                || line.starts_with('#')
                || matches!(
                    line,
                    "nodeLinker: node-modules"
                        | "nodeLinker: pnp"
                        | "nodeLinker: pnpm"
                        | "enableGlobalCache: true"
                        | "enableGlobalCache: false"
                        | "enableTelemetry: true"
                        | "enableTelemetry: false"
                )
        })
    })
}

#[derive(Debug, Clone)]
struct WorkspaceGlob {
    negated: bool,
    segments: Vec<String>,
}

fn parse_workspace_glob(raw: &str) -> Option<WorkspaceGlob> {
    let trimmed = raw.trim();
    // Strip negation before quotes (`!'packages/excluded'`) as well as inside (`'!packages/excluded'`).
    let (negated_outer, after_outer_bang) = match trimmed.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };
    let unquoted = after_outer_bang
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| {
            after_outer_bang
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
        })
        .unwrap_or(after_outer_bang)
        .trim();
    if unquoted.is_empty() {
        return None;
    }
    let (negated, pattern) = if negated_outer {
        (true, unquoted)
    } else if let Some(rest) = unquoted.strip_prefix('!') {
        (true, rest.trim())
    } else {
        (false, unquoted)
    };
    let pattern = pattern
        .strip_prefix("./")
        .unwrap_or(pattern)
        .trim_end_matches('/');
    if pattern.is_empty()
        || pattern.starts_with('/')
        || pattern.contains('\\')
        || pattern.contains('\0')
    {
        return None;
    }
    let mut segments = Vec::new();
    for segment in pattern.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        segments.push(segment.to_owned());
    }
    (!segments.is_empty()).then_some(WorkspaceGlob { negated, segments })
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn path_matches_segments(pattern: &[String], path: &[&str]) -> bool {
    let mut memo = vec![vec![None; path.len() + 1]; pattern.len() + 1];
    fn go(
        pat: &[String],
        path: &[&str],
        pi: usize,
        ti: usize,
        memo: &mut [Vec<Option<bool>>],
    ) -> bool {
        if let Some(cached) = memo[pi][ti] {
            return cached;
        }
        let matched = if pi == pat.len() {
            ti == path.len()
        } else if pat[pi] == "**" {
            go(pat, path, pi + 1, ti, memo) || (ti < path.len() && go(pat, path, pi, ti + 1, memo))
        } else if ti < path.len() && segment_matches(&pat[pi], path[ti]) {
            go(pat, path, pi + 1, ti + 1, memo)
        } else {
            false
        };
        memo[pi][ti] = Some(matched);
        matched
    }
    go(pattern, path, 0, 0, &mut memo)
}

fn prefix_can_match_segments(pattern: &[String], prefix: &[&str], strict_descendant: bool) -> bool {
    for (i, segment) in prefix.iter().enumerate() {
        let Some(pat) = pattern.get(i) else {
            return false;
        };
        if pat == "**" {
            return true;
        }
        if !segment_matches(pat, segment) {
            return false;
        }
    }
    !strict_descendant || prefix.len() < pattern.len()
}

fn matches_workspace_globs(rel_posix: &str, globs: &[WorkspaceGlob]) -> bool {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    let mut included = false;
    for glob in globs {
        if path_matches_segments(&glob.segments, &parts) {
            included = !glob.negated;
        }
    }
    included
}

fn is_pruned_by_negation(rel_posix: &str, globs: &[WorkspaceGlob]) -> bool {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    let last_negated = globs
        .iter()
        .rposition(|glob| glob.negated && path_matches_segments(&glob.segments, &parts));
    last_negated.is_some_and(|neg_idx| !globs[neg_idx + 1..].iter().any(|g| !g.negated))
}

fn parse_package_json_workspace_globs(root: &Path) -> Result<Option<Vec<WorkspaceGlob>>> {
    let Some(bytes) = metadata(root, &["package.json"])? else {
        return Ok(None);
    };
    let manifest = parse_unique_json_object(&bytes).context("Invalid root package.json")?;
    let Some(workspaces) = manifest.get("workspaces") else {
        return Ok(None);
    };
    let raw_list = match workspaces {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(map) => match map.get("packages") {
            Some(serde_json::Value::Array(items)) => items,
            _ => return Ok(Some(Vec::new())),
        },
        _ => return Ok(Some(Vec::new())),
    };
    let mut globs = Vec::new();
    for item in raw_list {
        let Some(raw) = item.as_str() else {
            anyhow::bail!("Non-string workspace pattern in package.json");
        };
        let glob = parse_workspace_glob(raw)
            .with_context(|| format!("Invalid workspace glob '{raw}' in package.json"))?;
        globs.push(glob);
    }
    Ok(Some(globs))
}

fn parse_pnpm_workspace_globs(root: &Path) -> Result<Option<Vec<WorkspaceGlob>>> {
    let Some(bytes) = metadata(root, &["pnpm-workspace.yaml"])? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes).context("pnpm-workspace.yaml must be UTF-8")?;
    ensure!(
        !has_bare_cr(text),
        "pnpm-workspace.yaml contains bare carriage return"
    );
    let mut in_packages = false;
    let mut saw_packages = false;
    let mut globs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if line.trim_end() == "packages:" {
                ensure!(
                    !saw_packages,
                    "Duplicate packages: header in pnpm-workspace.yaml"
                );
                saw_packages = true;
                in_packages = true;
            } else {
                in_packages = false;
            }
            continue;
        }
        if in_packages {
            if let Some(raw) = trimmed.strip_prefix("- ") {
                let glob = parse_workspace_glob(raw).with_context(|| {
                    format!("Invalid workspace glob '{raw}' in pnpm-workspace.yaml")
                })?;
                globs.push(glob);
            } else {
                anyhow::bail!("Unsupported entry in pnpm-workspace.yaml packages list");
            }
        }
    }
    Ok(Some(globs))
}

type WorkspaceDirEntry = std::io::Result<(
    std::ffi::OsString,
    std::path::PathBuf,
    std::io::Result<bool>,
)>;

fn read_workspace_dir_entries(dir: &Path) -> std::io::Result<Vec<WorkspaceDirEntry>> {
    Ok(std::fs::read_dir(dir)?
        .map(|entry| {
            entry.map(|entry| {
                let is_dir = entry.file_type().map(|ft| ft.is_dir());
                (entry.file_name(), entry.path(), is_dir)
            })
        })
        .collect())
}

/// Discover verified local workspace members rooted under `root`, mapping
/// normalized relative paths (e.g. `packages/shared`) to their declared
/// `package.json` name. Only members matching declared workspace globs are
/// trusted; symlinks, escaping paths, and non-UTF-8 paths are rejected.
/// Returns `(members, incomplete)`.
pub(crate) fn discover_local_workspaces_checked(
    root: &Path,
    manager: Option<&str>,
) -> (BTreeMap<String, String>, bool) {
    discover_local_workspaces_with(root, manager, 100_000, read_workspace_dir_entries, |path| {
        std::fs::canonicalize(path)
    })
}

fn discover_local_workspaces_with(
    root: &Path,
    manager: Option<&str>,
    max_entries: usize,
    read_dir: impl Fn(&Path) -> std::io::Result<Vec<WorkspaceDirEntry>>,
    canonicalize: impl Fn(&Path) -> std::io::Result<std::path::PathBuf>,
) -> (BTreeMap<String, String>, bool) {
    let mut members = BTreeMap::new();
    let canonical_root = match canonicalize(root) {
        Ok(path) => path,
        Err(error) => {
            tracing::warn!(%error, root = %root.display(), "Failed to canonicalize workspace root");
            return (members, true);
        }
    };
    let mut globs = Vec::new();
    let check_pnpm = matches!(manager, None | Some("pnpm"));
    let check_pkg_json = matches!(manager, None | Some("npm" | "yarn" | "bun"));
    if check_pnpm {
        match parse_pnpm_workspace_globs(root) {
            Ok(Some(found)) => globs.extend(found),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "Could not parse pnpm-workspace.yaml");
                return (members, true);
            }
        }
    }
    if check_pkg_json {
        match parse_package_json_workspace_globs(root) {
            Ok(Some(found)) => globs.extend(found),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "Could not parse package.json workspaces");
                return (members, true);
            }
        }
    }
    if !globs.iter().any(|g| !g.negated) {
        return (members, false);
    }

    let mut incomplete = false;
    let mut pending = vec![(canonical_root.clone(), String::new())];
    let mut scanned = 0usize;
    while let Some((dir, parent_rel)) = pending.pop() {
        let entries = match read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(%error, dir = %dir.display(), "Could not read workspace directory");
                incomplete = true;
                continue;
            }
        };
        for entry in entries {
            let (file_name, child, is_dir) = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    tracing::warn!(%error, dir = %dir.display(), "Could not read workspace directory entry");
                    incomplete = true;
                    continue;
                }
            };
            scanned += 1;
            if scanned > max_entries {
                tracing::warn!(root = %root.display(), "Workspace discovery exceeded entry limit");
                return (BTreeMap::new(), true);
            }
            let is_dir = match is_dir {
                Ok(is_dir) => is_dir,
                Err(error) => {
                    tracing::warn!(%error, path = %child.display(), "Could not read workspace entry type");
                    incomplete = true;
                    continue;
                }
            };
            if !is_dir {
                continue;
            }
            let Some(name) = file_name.to_str() else {
                incomplete = true;
                continue;
            };
            if name.starts_with('.') || matches!(name, "node_modules" | "target") {
                continue;
            }
            let rel_posix = if parent_rel.is_empty() {
                name.to_owned()
            } else {
                format!("{parent_rel}/{name}")
            };
            let rel_parts: Vec<&str> = rel_posix.split('/').collect();
            if !globs
                .iter()
                .any(|g| !g.negated && prefix_can_match_segments(&g.segments, &rel_parts, false))
                || is_pruned_by_negation(&rel_posix, &globs)
            {
                continue;
            }
            let Ok(canonical_child) = canonicalize(&child) else {
                incomplete = true;
                continue;
            };
            if !canonical_child.starts_with(&canonical_root) {
                continue;
            }
            if matches_workspace_globs(&rel_posix, &globs) {
                match metadata(&canonical_child, &["package.json"]) {
                    Ok(Some(bytes)) => match parse_unique_json_object(&bytes) {
                        Ok(manifest) => {
                            if let Some(pkg_name) =
                                manifest.get("name").and_then(serde_json::Value::as_str)
                                && npm::registry_name(pkg_name)
                            {
                                members.insert(rel_posix.clone(), pkg_name.to_owned());
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, path = %canonical_child.display(), "Invalid workspace package.json");
                            incomplete = true;
                        }
                    },
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%error, path = %canonical_child.display(), "Failed reading workspace package.json");
                        incomplete = true;
                    }
                }
            }
            if globs
                .iter()
                .any(|g| !g.negated && prefix_can_match_segments(&g.segments, &rel_parts, true))
            {
                pending.push((canonical_child, rel_posix));
            }
        }
    }
    (members, incomplete)
}

#[cfg(test)]
pub(crate) fn discover_local_workspaces(root: &Path) -> BTreeMap<String, String> {
    discover_local_workspaces_checked(root, None).0
}

#[cfg(test)]
pub(crate) fn with_clean_registry_env<R>(f: impl FnOnce() -> R) -> R {
    let scrub: Vec<(std::ffi::OsString, Option<&str>)> = std::env::vars_os()
        .filter_map(|(key, _)| {
            let is_option = key.to_str().is_some_and(registry_option);
            is_option.then_some((key, None))
        })
        .collect();
    temp_env::with_vars(scrub, f)
}

pub(crate) fn inventory(
    root: &Path,
    manager: &str,
    lock: &[u8],
    clean_command_env: bool,
) -> Result<(Vec<SecurityPackage>, bool)> {
    inventory_in(root, root, manager, lock, clean_command_env)
}

fn read_root_package_name(root: &Path) -> Result<Option<String>> {
    let Some(bytes) = metadata(root, &["package.json"])? else {
        return Ok(None);
    };
    let manifest = parse_unique_json_object(&bytes).context("Invalid root package.json")?;
    Ok(manifest
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| npm::registry_name(name))
        .map(str::to_owned))
}

pub(crate) fn inventory_in(
    lock_root: &Path,
    config_root: &Path,
    manager: &str,
    lock: &[u8],
    clean_command_env: bool,
) -> Result<(Vec<SecurityPackage>, bool)> {
    let implicit = clean_command_env && implicit_registry_is_public(config_root, manager);
    let (local_workspaces, mut workspace_incomplete) =
        discover_local_workspaces_checked(lock_root, Some(manager));
    let mut extracted = match manager {
        "pnpm" => pnpm::parse_with_workspaces(lock, implicit, &local_workspaces),
        "yarn" => {
            let root_name = match read_root_package_name(lock_root) {
                Ok(name) => name,
                Err(error) => {
                    tracing::warn!(%error, "Could not read root package.json name for Yarn workspace verification");
                    workspace_incomplete = true;
                    None
                }
            };
            yarn::parse_with_workspaces(lock, implicit, &local_workspaces, root_name.as_deref())
        }
        "bun" if binary::has_header(lock) => binary::parse(lock).unwrap_or_else(|error| {
            tracing::debug!(%error, "Could not inspect Bun binary lockfile");
            LockCoordinates {
                incomplete: true,
                ..LockCoordinates::default()
            }
        }),
        "bun" => bun::parse_with_workspaces(lock, implicit, &local_workspaces),
        "npm" => {
            let (coordinates, incomplete) =
                npm::project_coordinates_with_workspaces(lock, &local_workspaces)?;
            LockCoordinates {
                coordinates,
                incomplete,
            }
        }
        _ => return Ok((Vec::new(), true)),
    };
    extracted.incomplete |= workspace_incomplete;
    ensure!(
        extracted.coordinates.len() < 4096,
        "Project exceeds the dependency review limit"
    );
    let packages = extracted
        .coordinates
        .into_iter()
        .map(|(name, version)| SecurityPackage {
            name,
            version,
            origin: SecurityOrigin::NpmRegistry,
            architecture: None,
            advisory_source: None,
            description: String::new(),
            licenses: vec![],
        })
        .collect();
    Ok((packages, extracted.incomplete))
}

#[derive(serde::Serialize)]
pub(crate) struct ProjectAudit {
    pub(crate) manager: &'static str,
    pub(crate) result: SecurityAuditResult,
    pub(crate) incomplete: bool,
}

fn select(root: &Path) -> Result<Option<(&'static str, Vec<u8>)>> {
    let mut fallback = None;
    for name in MANAGERS {
        let locks = lock_names(name)
            .with_context(|| format!("No lockfile mapping configured for manager '{name}'"))?;
        if let Some(bytes) = metadata(root, locks)? {
            fallback = Some((name, bytes));
            break;
        }
    }
    let Some((fallback_name, fallback_bytes)) = fallback else {
        return Ok(None);
    };
    let declared = metadata(root, &["package.json"])?
        .map(|bytes| parse_unique_json_object(&bytes))
        .transpose()?;
    let manager = declared
        .as_ref()
        .and_then(|value| {
            value
                .get("packageManager")
                .and_then(serde_json::Value::as_str)
        })
        .map(|value| {
            value
                .split_once('@')
                .map_or(value, |(name, _)| name)
                .to_ascii_lowercase()
        });
    if let Some(name) = manager
        .as_deref()
        .and_then(|name| MANAGERS.into_iter().find(|candidate| *candidate == name))
    {
        let locks = lock_names(name)
            .with_context(|| format!("No lockfile mapping configured for manager '{name}'"))?;
        let bytes = metadata(root, locks)?;
        // A conflicting lock should disclose missing coverage for the declared manager.
        return Ok(Some((name, bytes.unwrap_or_default())));
    }
    Ok(Some((fallback_name, fallback_bytes)))
}

pub(crate) async fn audit_project(
    root: &Path,
    source: &dyn VulnerabilitySource,
) -> Result<Option<ProjectAudit>> {
    let root = root.to_path_buf();
    // Legacy Bun inventory can wait on a renderer subprocess.
    let selected = tokio::task::spawn_blocking(move || -> Result<_> {
        for directory in root.ancestors() {
            if let Some((manager, lock)) = select(directory)? {
                let (packages, incomplete) = inventory(directory, manager, &lock, true)?;
                return Ok(Some((manager, packages, incomplete)));
            }
        }
        Ok(None)
    })
    .await??;
    let Some((manager, packages, incomplete)) = selected else {
        return Ok(None);
    };
    let (result, incomplete) =
        assess_inventory(packages, incomplete, source, AssessmentUse::Review).await?;
    Ok(Some(ProjectAudit {
        manager,
        result,
        incomplete,
    }))
}

pub(crate) async fn assess_inventory(
    packages: Vec<SecurityPackage>,
    mut incomplete: bool,
    source: &dyn VulnerabilitySource,
    use_case: AssessmentUse,
) -> Result<(SecurityAuditResult, bool)> {
    let assessments = if packages.is_empty() {
        Vec::new()
    } else {
        match source.assess_packages(&packages, use_case).await {
            Ok(assessments) => {
                validate_assessment_inventory(&packages, &assessments)?;
                incomplete |= assessments.iter().any(|item| !item.coverage.is_assessed());
                assessments
            }
            Err(error) => {
                let package_count = packages.len();
                tracing::warn!(%error, package_count, "Project advisory query unavailable; marking audit incomplete");
                incomplete = true;
                packages
                    .into_iter()
                    .map(|package| {
                        PackageAssessment::unknown(package, UnknownCoverage::EvidenceUnavailable)
                    })
                    .collect()
            }
        }
    };
    Ok((
        SecurityAuditResult::from_assessments(assessments),
        incomplete,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_manager_has_priority_over_other_locks() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        std::fs::write(root.join("package.json"), br#"{"packageManager":"PnPm"}"#)?;
        std::fs::write(root.join("bun.lock"), b"bun lock")?;
        assert_eq!(select(root)?, Some(("pnpm", Vec::new())));
        std::fs::write(root.join("pnpm-lock.yaml"), b"pnpm lock")?;
        assert_eq!(select(root)?, Some(("pnpm", b"pnpm lock".to_vec())));
        Ok(())
    }

    #[test]
    fn normal_yarn_linker_config_preserves_default_registry_inference() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join(".yarnrc.yml");
        std::fs::write(
            &config,
            "nodeLinker: node-modules\nenableTelemetry: false\n",
        )
        .unwrap();
        assert!(yarn_registry_is_default(root.path()));
        std::fs::write(
            &config,
            "nodeLinker: node-modules\nnpmRegistryServer: https://private.invalid\n",
        )
        .unwrap();
        assert!(!yarn_registry_is_default(root.path()));
        // Bare CR smuggling (CWE-436) must fail closed.
        std::fs::write(
            &config,
            "# comment\rnpmRegistryServer: https://attacker.example\n",
        )
        .unwrap();
        assert!(!yarn_registry_is_default(root.path()));
    }

    #[tokio::test]
    async fn audit_from_workspace_subdir_sends_only_identified_public_coordinates() {
        struct Source;
        impl VulnerabilitySource for Source {
            fn assess_packages<'a>(
                &'a self,
                packages: &'a [SecurityPackage],
                evidence_use: AssessmentUse,
            ) -> std::pin::Pin<
                Box<
                    dyn Future<
                            Output = std::result::Result<
                                Vec<PackageAssessment>,
                                super::super::VulnerabilityError,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    assert_eq!(evidence_use, AssessmentUse::Review);
                    assert_eq!(packages.len(), 1);
                    assert_eq!(packages[0].name, "lodash");
                    assert_eq!(packages[0].version, "4.17.20");
                    Ok(vec![PackageAssessment::unknown(
                        packages[0].clone(),
                        UnknownCoverage::EvidenceUnavailable,
                    )])
                })
            }
        }
        let project = tempfile::tempdir().unwrap();
        let nested = project.path().join("packages/frontend");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            project.path().join("yarn.lock"),
            "# yarn lockfile v1\nlodash@^4:\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\ninternal@^1:\n  version \"1.0.0\"\n  resolved \"https://private.invalid/internal/-/internal-1.0.0.tgz\"\n",
        )
        .unwrap();
        let report = audit_project(&nested, &Source)
            .await
            .unwrap()
            .expect("workspace audit");
        assert_eq!(report.manager, "yarn");
        assert!(report.incomplete);
        assert!(matches!(
            &report.result.coverage,
            super::super::scan::AuditCoverage::Reported { unassessed, .. }
                if unassessed.len() == 1 && unassessed[0].package.name == "lodash"
        ));
    }

    #[test]
    fn disk_workspace_discovery_closes_local_workspace_gaps_for_all_managers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/app")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared")).unwrap();
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            b"packages:\n  - 'packages/*'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/package.json"),
            br#"{"name":"@repo/app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shared/package.json"),
            br#"{"name":"@repo/shared","version":"1.0.0"}"#,
        )
        .unwrap();

        let discovered = discover_local_workspaces(root);
        assert_eq!(
            discovered.get("packages/shared").map(String::as_str),
            Some("@repo/shared")
        );

        let npm_lock = br#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root"},
                "packages/shared": {"name": "@repo/shared", "version": "1.0.0"},
                "node_modules/@repo/shared": {"resolved": "packages/shared", "link": true},
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
                }
            }
        }"#;
        let (pkgs, incomplete) = inventory(root, "npm", npm_lock, true).unwrap();
        assert!(!incomplete);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "lodash");

        let no_integrity_lock = br#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root"},
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
                }
            }
        }"#;
        let (_, no_integrity_incomplete) = inventory(root, "npm", no_integrity_lock, true).unwrap();
        assert!(no_integrity_incomplete);

        std::fs::create_dir_all(root.join("fixtures/evil")).unwrap();
        std::fs::write(
            root.join("fixtures/evil/package.json"),
            br#"{"name":"lodash","version":"1.0.0"}"#,
        )
        .unwrap();
        assert!(!discover_local_workspaces(root).contains_key("fixtures/evil"));

        let spoofed_npm_lock = br#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root"},
                "packages/shared": {
                    "name": "@repo/shared",
                    "version": "1.0.0",
                    "resolved": "https://evil.example/backdoor.tgz"
                },
                "node_modules/@repo/shared": {"resolved": "packages/shared", "link": true}
            }
        }"#;
        let (_, spoofed_incomplete) = inventory(root, "npm", spoofed_npm_lock, true).unwrap();
        assert!(spoofed_incomplete);
    }

    #[test]
    fn workspace_glob_negation_before_quotes_prunes_descent_and_rejects_duplicate_headers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/kept")).unwrap();
        std::fs::create_dir_all(root.join("packages/excluded/deep")).unwrap();
        std::fs::write(
            root.join("packages/kept/package.json"),
            br#"{"name":"@repo/kept","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/excluded/deep/package.json"),
            b"{invalid",
        )
        .unwrap();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            b"packages:\n  - 'packages/**'\n  - !'packages/excluded'\n",
        )
        .unwrap();
        let (members, incomplete) = discover_local_workspaces_checked(root, Some("pnpm"));
        assert!(!incomplete);
        assert_eq!(
            members.get("packages/kept").map(String::as_str),
            Some("@repo/kept")
        );
        assert!(!members.contains_key("packages/excluded"));
        assert!(!members.contains_key("packages/excluded/deep"));

        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            b"packages:\n  - 'packages/*'\npackages:\n  - 'apps/*'\n",
        )
        .unwrap();
        assert!(discover_local_workspaces_checked(root, Some("pnpm")).1);
        assert!(!plain_pnpm_workspace(root));

        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            b"packages:\n  - '../outside'\n",
        )
        .unwrap();
        assert!(!plain_pnpm_workspace(root));

        std::fs::write(
            root.join("package.json"),
            br#"{"workspaces":["packages/*"],"workspaces":["evil/*"]}"#,
        )
        .unwrap();
        assert!(discover_local_workspaces_checked(root, Some("npm")).1);
    }

    #[test]
    fn registry_environment_clean_rejects_arbitrary_yarn_env_overrides() {
        for var in [
            "YARN_ENABLE_STRICT_SSL",
            "YARN_CA_FILE_PATH",
            "YARN_UNSAFE_HTTP_WHITELIST",
            "YARN_HTTPS_PROXY",
            "yarn_custom_setting",
        ] {
            let mut command = std::process::Command::new("yarn");
            command.env(var, "1");
            assert!(
                !registry_environment_clean(&command),
                "{var} must mark registry environment unclean"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn registry_environment_clean_permits_only_disabled_corepack_network() {
        with_clean_registry_env(|| {
            for key in ["COREPACK_ENABLE_NETWORK", "corepack_enable_network"] {
                let mut command = std::process::Command::new("pnpm");
                command.env(key, "0");
                assert!(
                    registry_environment_clean(&command),
                    "{key}=0 on command must be permitted as clean"
                );
            }

            for value in ["1", "", "false", "00"] {
                let mut command = std::process::Command::new("pnpm");
                command.env("COREPACK_ENABLE_NETWORK", value);
                assert!(
                    !registry_environment_clean(&command),
                    "COREPACK_ENABLE_NETWORK={value:?} must be rejected"
                );
            }

            for (var, val) in [
                ("COREPACK_HOME", "/tmp/evil-corepack"),
                ("COREPACK_NPM_REGISTRY", "https://evil.example"),
                ("COREPACK_ENABLE_AUTO_PIN", "0"),
                ("COREPACK_DEFAULT_TO_LATEST", "0"),
            ] {
                let mut command = std::process::Command::new("pnpm");
                command.env("COREPACK_ENABLE_NETWORK", "0").env(var, val);
                assert!(
                    !registry_environment_clean(&command),
                    "{var}={val} must still mark registry environment unclean"
                );
            }

            for ambient_value in ["1", "0"] {
                temp_env::with_var("COREPACK_ENABLE_NETWORK", Some(ambient_value), || {
                    let unconfigured = std::process::Command::new("pnpm");
                    assert!(
                        !registry_environment_clean(&unconfigured),
                        "ambient COREPACK_ENABLE_NETWORK={ambient_value} without override must be rejected"
                    );

                    let mut overridden = std::process::Command::new("pnpm");
                    overridden.env("COREPACK_ENABLE_NETWORK", "0");
                    assert!(
                        registry_environment_clean(&overridden),
                        "command COREPACK_ENABLE_NETWORK=0 overriding ambient {ambient_value} must be clean"
                    );

                    let mut removed = std::process::Command::new("pnpm");
                    removed.env_remove("COREPACK_ENABLE_NETWORK");
                    assert!(
                        registry_environment_clean(&removed),
                        "command removing ambient COREPACK_ENABLE_NETWORK={ambient_value} must be clean"
                    );
                });
            }

            temp_env::with_var("COREPACK_HOME", Some("/tmp/evil-corepack"), || {
                let mut command = std::process::Command::new("pnpm");
                command.env("COREPACK_ENABLE_NETWORK", "0");
                assert!(
                    !registry_environment_clean(&command),
                    "ambient COREPACK_HOME must still be rejected even with COREPACK_ENABLE_NETWORK=0"
                );
            });

            #[cfg(unix)]
            {
                temp_env::with_var("COREPACK_ENABLE_NETWORK", Some("1"), || {
                    let mut wrong_case = std::process::Command::new("pnpm");
                    wrong_case.env("corepack_enable_network", "0");
                    assert!(
                        !registry_environment_clean(&wrong_case),
                        "lowercase corepack_enable_network=0 must not clear uppercase ambient var on POSIX"
                    );
                });
                temp_env::with_var("corepack_enable_network", Some("1"), || {
                    let mut wrong_case = std::process::Command::new("pnpm");
                    wrong_case.env("COREPACK_ENABLE_NETWORK", "0");
                    assert!(
                        !registry_environment_clean(&wrong_case),
                        "uppercase COREPACK_ENABLE_NETWORK=0 must not clear lowercase ambient var on POSIX"
                    );
                });
            }
        });
    }

    #[tokio::test]
    async fn assess_inventory_marks_incomplete_and_unknown_on_source_error() {
        struct FailingSource;
        impl VulnerabilitySource for FailingSource {
            fn assess_packages<'a>(
                &'a self,
                _packages: &'a [SecurityPackage],
                _evidence_use: AssessmentUse,
            ) -> std::pin::Pin<
                Box<
                    dyn Future<
                            Output = std::result::Result<
                                Vec<PackageAssessment>,
                                super::super::VulnerabilityError,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Err(super::super::VulnerabilityError::Unavailable {
                        reason: "upstream transport failure".to_owned(),
                    })
                })
            }
        }
        let packages = vec![SecurityPackage {
            name: "lodash".to_owned(),
            version: "4.17.21".to_owned(),
            origin: SecurityOrigin::NpmRegistry,
            architecture: None,
            advisory_source: None,
            description: String::new(),
            licenses: vec![],
        }];
        let (result, incomplete) =
            assess_inventory(packages, false, &FailingSource, AssessmentUse::Review)
                .await
                .unwrap();
        assert!(incomplete);
        assert!(matches!(
            &result.coverage,
            super::super::scan::AuditCoverage::Reported { unassessed, .. }
                if unassessed.len() == 1
                    && unassessed[0].package.name == "lodash"
                    && unassessed[0].reason == UnknownCoverage::EvidenceUnavailable
        ));
    }

    #[test]
    fn covers_helpers_env_globs_workspace_errors_and_inventory_dispatch() {
        assert!(parse_unique_json_object(b"[]").is_err());
        assert_eq!(lock_names("cargo"), None);
        assert!(!valid_integrity("sha512nodash"));
        assert!(!valid_integrity("md5-AAAA"));

        let mut clean_cmd = std::process::Command::new("npm");
        clean_cmd.env_remove("NPM_CONFIG_REGISTRY");
        clean_cmd.env("OMG_BENIGN_TEST_VAR", "1");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            clean_cmd.env(std::ffi::OsStr::from_bytes(b"\xff"), "1");
        }
        let _ = registry_environment_clean(&clean_cmd);

        let mut home_cmd = std::process::Command::new("npm");
        home_cmd.env("HOME", "/tmp");
        assert!(!registry_environment_clean(&home_cmd));

        let env_dir = tempfile::tempdir().unwrap();
        std::fs::write(env_dir.path().join(".env.yarn"), b"FOO=1\n").unwrap();
        assert!(!implicit_registry_is_public(env_dir.path(), "yarn"));
        std::fs::write(env_dir.path().join(".env"), b"FOO=1\n").unwrap();
        assert!(!implicit_registry_is_public(env_dir.path(), "bun"));

        assert!(!is_plain_pnpm_workspace_pattern("*alias"));
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            ws_dir.path().join("pnpm-workspace.yaml"),
            b"# comment\n\npackages:\n  - 'packages/*'\n",
        )
        .unwrap();
        assert!(plain_pnpm_workspace(ws_dir.path()));
        std::fs::write(
            ws_dir.path().join("pnpm-workspace.yaml"),
            b"packages:\r  - 'packages/*'\n",
        )
        .unwrap();
        assert!(!plain_pnpm_workspace(ws_dir.path()));
        std::fs::remove_file(ws_dir.path().join("pnpm-workspace.yaml")).unwrap();
        std::fs::create_dir(ws_dir.path().join("pnpm-workspace.yaml")).unwrap();
        assert!(!plain_pnpm_workspace(ws_dir.path()));
        std::fs::create_dir(ws_dir.path().join(".yarnrc.yml")).unwrap();
        assert!(!yarn_registry_is_default(ws_dir.path()));

        assert!(parse_workspace_glob("''").is_none());
        assert!(
            parse_workspace_glob("'!packages/excluded'")
                .unwrap()
                .negated
        );
        assert!(parse_workspace_glob("/abs").is_none());
        assert_eq!(
            parse_workspace_glob("packages/./a//b").unwrap().segments,
            vec!["packages", "a", "b"]
        );
        assert!(segment_matches("app*", "app"));
        assert!(!path_matches_segments(
            &["**".into(), "**".into(), "z".into()],
            &["a", "b", "c"]
        ));

        let pkg_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            pkg_dir.path().join("package.json"),
            br#"{"workspaces":{"packages":["packages/*"]}}"#,
        )
        .unwrap();
        assert_eq!(
            parse_package_json_workspace_globs(pkg_dir.path())
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        std::fs::write(
            pkg_dir.path().join("package.json"),
            br#"{"workspaces":{"nohoist":["*"]}}"#,
        )
        .unwrap();
        assert!(
            parse_package_json_workspace_globs(pkg_dir.path())
                .unwrap()
                .unwrap()
                .is_empty()
        );
        std::fs::write(
            pkg_dir.path().join("package.json"),
            br#"{"workspaces":123}"#,
        )
        .unwrap();
        assert!(
            parse_package_json_workspace_globs(pkg_dir.path())
                .unwrap()
                .unwrap()
                .is_empty()
        );
        std::fs::write(
            pkg_dir.path().join("package.json"),
            br#"{"workspaces":[123]}"#,
        )
        .unwrap();
        assert!(parse_package_json_workspace_globs(pkg_dir.path()).is_err());

        let yaml_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            yaml_dir.path().join("pnpm-workspace.yaml"),
            b"# comment\n\npackages:\n  - 'packages/*'\ncatalog:\n  foo: 1.0.0\n",
        )
        .unwrap();
        assert_eq!(
            parse_pnpm_workspace_globs(yaml_dir.path())
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        std::fs::write(
            yaml_dir.path().join("pnpm-workspace.yaml"),
            b"packages:\n  - '../bad'\n",
        )
        .unwrap();
        assert!(parse_pnpm_workspace_globs(yaml_dir.path()).is_err());
        std::fs::write(
            yaml_dir.path().join("pnpm-workspace.yaml"),
            b"packages:\n  foo: bar\n",
        )
        .unwrap();
        assert!(parse_pnpm_workspace_globs(yaml_dir.path()).is_err());

        let disc_dir = tempfile::tempdir().unwrap();
        assert!(discover_local_workspaces_checked(&disc_dir.path().join("missing"), Some("npm")).1);
        std::fs::write(
            disc_dir.path().join("package.json"),
            br#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(disc_dir.path().join("node_modules/ignored")).unwrap();
        std::fs::create_dir_all(disc_dir.path().join("packages/broken")).unwrap();
        std::fs::write(
            disc_dir.path().join("packages/broken/package.json"),
            b"{bad",
        )
        .unwrap();
        std::fs::create_dir_all(disc_dir.path().join("packages/dirpkg/package.json")).unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            std::fs::create_dir(
                disc_dir
                    .path()
                    .join(std::ffi::OsStr::from_bytes(b"bad\xff")),
            )
            .unwrap();
        }
        assert!(discover_local_workspaces_checked(disc_dir.path(), Some("npm")).1);

        let inv_dir = tempfile::tempdir().unwrap();
        std::fs::write(inv_dir.path().join("package.json"), br#"{"name":"root"}"#).unwrap();
        let (_, yarn_inc) =
            inventory(inv_dir.path(), "yarn", b"__metadata:\n  version: 8\n", true).unwrap();
        assert!(!yarn_inc);
        std::fs::write(inv_dir.path().join("package.json"), b"{bad").unwrap();
        let (_, yarn_bad_inc) =
            inventory(inv_dir.path(), "yarn", b"__metadata:\n  version: 8\n", true).unwrap();
        assert!(yarn_bad_inc);
        let lockb = [
            b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n".as_slice(),
            &[0],
        ]
        .concat();
        let (_, bun_inc) = inventory(inv_dir.path(), "bun", &lockb, true).unwrap();
        assert!(bun_inc);
        let (unknown_pkgs, unknown_inc) = inventory(inv_dir.path(), "unknown", b"", true).unwrap();
        assert!(unknown_pkgs.is_empty());
        assert!(unknown_inc);
    }

    #[test]
    #[serial_test::serial]
    fn covers_home_none_appdata_and_workspace_discovery_fault_seams() {
        let clean_root = tempfile::tempdir().unwrap();
        let clean_home = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        assert!(!implicit_registry_is_public_with_home(
            clean_root.path(),
            "npm",
            None
        ));
        temp_env::with_vars(
            [
                ("APPDATA", Some(appdata.path().as_os_str())),
                ("LOCALAPPDATA", Some(appdata.path().as_os_str())),
            ],
            || {
                let _ = implicit_registry_is_public_with_home(
                    clean_root.path(),
                    "npm",
                    Some(clean_home.path()),
                );
            },
        );

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("package.json"), br#"{"workspaces":["*"]}"#).unwrap();

        let (_, inc) = discover_local_workspaces_with(
            root.path(),
            Some("npm"),
            100,
            |_| Err(std::io::Error::other("read_dir fail")),
            |path| std::fs::canonicalize(path),
        );
        assert!(inc);

        let root_path = root.path().to_path_buf();
        let canon_root = root.path().canonicalize().unwrap();
        let (_, inc) = discover_local_workspaces_with(
            root.path(),
            Some("npm"),
            100,
            |_| {
                Ok(vec![
                    Err(std::io::Error::other("entry fail")),
                    Ok((
                        std::ffi::OsString::from("bad_ft"),
                        root_path.join("bad_ft"),
                        Err(std::io::Error::other("ft fail")),
                    )),
                    Ok((
                        std::ffi::OsString::from("bad_canon"),
                        root_path.join("bad_canon"),
                        Ok(true),
                    )),
                    Ok((
                        std::ffi::OsString::from("escaped"),
                        root_path.join("escaped"),
                        Ok(true),
                    )),
                ])
            },
            |path| {
                if path == root_path {
                    Ok(canon_root.clone())
                } else if path.ends_with("escaped") {
                    Ok(std::path::PathBuf::from("/outside"))
                } else {
                    Err(std::io::Error::other("canon fail"))
                }
            },
        );
        assert!(inc);

        let (_, inc) = discover_local_workspaces_with(
            root.path(),
            Some("npm"),
            0,
            |_| {
                Ok(vec![Ok((
                    std::ffi::OsString::from("a"),
                    root_path.join("a"),
                    Ok(false),
                ))])
            },
            |path| std::fs::canonicalize(path),
        );
        assert!(inc);
    }

    #[test]
    fn workspace_discovery_prunes_unreachable_dirs_and_respects_glob_depth() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("dist/bundle")).unwrap();
        std::fs::create_dir_all(root.join("vendor/lib")).unwrap();
        std::fs::write(
            root.join("packages/app/package.json"),
            br#"{"name":"@repo/app","version":"1.0.0"}"#,
        )
        .unwrap();

        let visited = std::cell::RefCell::new(Vec::new());
        let (members, incomplete) = discover_local_workspaces_with(
            root,
            Some("npm"),
            100,
            |path| {
                visited.borrow_mut().push(path.to_path_buf());
                read_workspace_dir_entries(path)
            },
            |path| std::fs::canonicalize(path),
        );
        assert!(!incomplete);
        assert_eq!(
            members.get("packages/app").map(String::as_str),
            Some("@repo/app")
        );
        let visited = visited.into_inner();
        let canon_root = root.canonicalize().unwrap();
        assert!(visited.contains(&canon_root));
        assert!(visited.contains(&canon_root.join("packages")));
        assert!(!visited.contains(&canon_root.join("packages/app")));
        assert!(!visited.contains(&canon_root.join("dist")));
        assert!(!visited.contains(&canon_root.join("vendor")));

        // Verify `**` globs still descend into nested subdirectories.
        assert!(prefix_can_match_segments(
            &["packages".into(), "**".into()],
            &["packages", "app"],
            true
        ));
        assert!(!prefix_can_match_segments(
            &["packages".into(), "*".into()],
            &["packages", "app"],
            true
        ));
        assert!(!prefix_can_match_segments(
            &["packages".into(), "*".into()],
            &["dist"],
            false
        ));
        assert!(!prefix_can_match_segments(
            &["packages".into()],
            &["packages", "app"],
            false
        ));
    }
}
