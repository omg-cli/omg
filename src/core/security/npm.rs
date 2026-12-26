//! Exact public npm identities admitted before package materialization.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

const MAX_LOCK_PACKAGES: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NpmSpec {
    pub(crate) name: String,
    pub(crate) version: Option<String>,
}

impl NpmSpec {
    pub(crate) fn parse(input: &str) -> Result<Self> {
        ensure!(input.len() <= 380, "npm selector exceeds its limit");
        let (name, version) = match input.rsplit_once('@') {
            Some((name, version)) if !name.is_empty() => {
                exact_version(version)?;
                (name, Some(version.to_owned()))
            }
            _ => (input, None),
        };
        ensure!(
            registry_name(name),
            "Expected a public npm registry package name"
        );
        Ok(Self {
            name: name.to_owned(),
            version,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NpmPackage {
    optional: bool,
    required_by: Vec<std::sync::Arc<str>>,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) resolved: String,
    pub(crate) integrity: String,
}

#[derive(Debug)]
pub(crate) struct NpmLock {
    pub(crate) sha256: String,
    pub(crate) packages: BTreeMap<String, NpmPackage>,
}

impl NpmLock {
    pub(crate) fn verify_installed(
        &self,
        staging: &std::path::Path,
        requested: &NpmSpec,
    ) -> Result<()> {
        self.verify_installed_with(staging, requested, &|path| std::fs::symlink_metadata(path))
    }

    fn verify_installed_with(
        &self,
        staging: &std::path::Path,
        requested: &NpmSpec,
        metadata: &dyn Fn(&std::path::Path) -> std::io::Result<std::fs::Metadata>,
    ) -> Result<()> {
        let mut pending = vec![(staging.join("node_modules"), false)];
        let mut seen = std::collections::BTreeSet::new();
        let mut examined = 0;
        while let Some((directory, scope)) = pending.pop() {
            ensure!(
                metadata(&directory)?.is_dir(),
                "npm package directory is not a real directory"
            );
            for entry in std::fs::read_dir(&directory)? {
                examined += 1;
                ensure!(
                    examined <= self.packages.len() * 4 + 2,
                    "Installed npm tree exceeds the reviewed inventory bound"
                );
                let entry = entry?;
                let filename = entry.file_name();
                let name = filename
                    .to_str()
                    .context("Installed npm path is not UTF-8")?;
                ensure!(!name.contains('\\'), "Invalid installed npm path component");
                if !scope && matches!(name, ".bin" | ".package-lock.json") {
                    continue;
                }
                let path = entry.path();
                ensure!(
                    entry.file_type()?.is_dir(),
                    "Installed npm package is a link or non-directory"
                );
                if !scope && name.starts_with('@') {
                    pending.push((path, true));
                    continue;
                }
                let relative = path
                    .strip_prefix(staging)?
                    .to_str()
                    .context("Installed npm path is not UTF-8")?
                    .replace('\\', "/");
                let expected = self
                    .packages
                    .get(&relative)
                    .context("Installed npm package was not reviewed")?;
                let bytes = read_metadata(&path.join("package.json"), 1024 * 1024)?;
                let package = super::project_lock::parse_unique_json_object(&bytes)?;
                ensure!(
                    package.get("name").and_then(serde_json::Value::as_str)
                        == Some(expected.name.as_str())
                        && package.get("version").and_then(serde_json::Value::as_str)
                            == Some(expected.version.as_str()),
                    "Installed npm identity differs from the reviewed version"
                );
                seen.insert(relative);
                let nested = path.join("node_modules");
                match metadata(&nested) {
                    Ok(metadata) => {
                        ensure!(
                            metadata.is_dir(),
                            "Nested npm inventory is not a real directory"
                        );
                        pending.push((nested, false));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        ensure!(
            seen.contains(&format!("node_modules/{}", requested.name)),
            "The requested npm package was not installed"
        );
        for (path, package) in &self.packages {
            if seen.contains(path) {
                continue;
            }
            ensure!(
                package.optional
                    && package
                        .required_by
                        .iter()
                        .all(|parent| !seen.contains(parent.as_ref())),
                "Required npm package was not installed at {path}"
            );
        }
        Ok(())
    }

    pub(crate) fn parse(bytes: &[u8], requested: &NpmSpec) -> Result<Self> {
        ensure!(
            bytes.len() <= super::project_lock::MAX_METADATA_BYTES,
            "npm lock exceeds 16 MiB"
        );
        let lock: RawLock = serde_json::from_slice(bytes).context("Invalid npm lock")?;
        ensure!(
            lock.lockfile_version == 3,
            "npm advisory review requires a version 3 lock"
        );
        ensure!(
            (2..=MAX_LOCK_PACKAGES + 1).contains(&lock.packages.len()),
            "npm lock inventory must contain 1 to {MAX_LOCK_PACKAGES} packages"
        );
        ensure!(
            registry_name(&requested.name),
            "Invalid requested npm identity"
        );
        let root = lock
            .packages
            .get("")
            .context("npm lock has no project root")?;
        let selected = lock
            .packages
            .get(&format!("node_modules/{}", requested.name))
            .context("npm lock omits the selected package")?;
        let selected_version = selected
            .version
            .as_deref()
            .context("Selected npm package has no exact version")?;
        ensure!(
            root.dependencies.len() == 1
                && root
                    .dependencies
                    .get(&requested.name)
                    .is_some_and(|version| version == selected_version),
            "npm lock root differs from the selected package"
        );
        ensure!(
            requested
                .version
                .as_deref()
                .is_none_or(|version| version == selected_version),
            "npm lock changed the requested exact version"
        );
        let mut packages = BTreeMap::new();
        for (path, entry) in &lock.packages {
            if path.is_empty() {
                continue;
            }
            ensure!(path.len() <= 4096, "npm lock path exceeds its limit");
            let relative = path
                .strip_prefix("node_modules/")
                .context("npm lock contains a non-package path")?;
            let mut name = "";
            for component in relative.split("/node_modules/") {
                ensure!(
                    registry_name(component),
                    "npm lock contains an invalid nested package path"
                );
                name = component;
            }
            ensure!(
                !entry.link,
                "npm lock links cannot establish registry identity"
            );
            ensure!(
                entry
                    .name
                    .as_deref()
                    .is_none_or(|declared| declared == name),
                "npm lock aliases cannot establish registry identity"
            );
            let version = entry
                .version
                .as_deref()
                .context("npm lock package has no version")?;
            let resolved = entry
                .resolved
                .as_deref()
                .context("npm lock package has no registry tarball")?;
            let integrity = entry
                .integrity
                .as_deref()
                .context("npm lock package has no integrity")?;
            validate_public_tarball_entry(name, version, resolved, integrity, true)?;
            packages.insert(
                path.clone(),
                NpmPackage {
                    optional: entry.optional,
                    required_by: Vec::new(),
                    name: name.into(),
                    version: version.into(),
                    resolved: resolved.into(),
                    integrity: integrity.into(),
                },
            );
        }
        for (path, entry) in &lock.packages {
            let dependent = std::sync::Arc::<str>::from(path.as_str());
            for dependency in entry
                .dependencies
                .keys()
                .chain(entry.optional_dependencies.keys())
            {
                ensure!(
                    registry_name(dependency),
                    "npm dependency has no registry identity"
                );
                let mut parent = path.as_str();
                loop {
                    let candidate = if parent.is_empty() {
                        format!("node_modules/{dependency}")
                    } else {
                        format!("{parent}/node_modules/{dependency}")
                    };
                    if let Some(target) = packages.get_mut(&candidate) {
                        // npm marks the whole optional subtree optional. Its installed
                        // members still need their own non-optional dependencies.
                        if target.optional && !entry.optional_dependencies.contains_key(dependency)
                        {
                            target.required_by.push(std::sync::Arc::clone(&dependent));
                        }
                        break;
                    }
                    ensure!(!parent.is_empty(), "npm lock omits a resolved dependency");
                    parent = parent
                        .rsplit_once("/node_modules/")
                        .map_or("", |(ancestor, _)| ancestor);
                }
            }
        }
        Ok(Self {
            sha256: hex::encode(Sha256::digest(bytes)),
            packages,
        })
    }
}

/// Open a regular file without following symlinks or blocking on FIFOs (CWE-59 / CWE-400).
pub(super) fn open_regular_nofollow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(file)
}

pub(crate) fn read_metadata(path: &std::path::Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let file = open_regular_nofollow(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "Metadata file exceeds its byte limit");
    Ok(bytes)
}

pub(crate) fn manager_identity(release: &std::path::Path) -> Result<BTreeMap<String, String>> {
    use std::fs;
    use std::io::Read as _;
    let root = release.canonicalize()?;
    let npm = root.join("lib/node_modules/npm");
    let bin_dir = root.join("bin");
    let bin_npm = bin_dir.join("npm");
    let bin_node = bin_dir.join("node");
    ensure!(
        fs::symlink_metadata(&npm)?.is_dir() && npm.canonicalize()? == npm,
        "Bundled npm must have a real implementation directory"
    );
    ensure!(
        bin_dir.canonicalize()? == bin_dir,
        "Managed bin directory must not traverse a symlink"
    );
    let mut pending = vec![npm.clone(), bin_npm.clone(), bin_node.clone()];
    let mut directories = std::collections::BTreeSet::new();
    let mut identity = BTreeMap::new();
    let mut entries = 0usize;
    let mut npm_bytes = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    while let Some(path) = pending.pop() {
        entries += 1;
        ensure!(
            entries <= 16_384,
            "Bundled npm implementation exceeds its entry limit"
        );
        let relative = path
            .strip_prefix(&root)?
            .to_str()
            .context("npm implementation path is not UTF-8")?;
        #[cfg(unix)]
        ensure!(
            !relative.contains('\\'),
            "npm implementation path contains a backslash"
        );
        let relative = relative.replace(std::path::MAIN_SEPARATOR, "/");
        let metadata = fs::symlink_metadata(&path)?;
        let is_symlink = metadata.is_symlink();
        let (target, expected) = if is_symlink {
            let target = path.canonicalize()?;
            ensure!(
                target.starts_with(&root),
                "npm implementation escapes its managed release"
            );
            if path.starts_with(&npm) || path == bin_npm {
                ensure!(
                    target.starts_with(&npm),
                    "npm implementation escapes its package directory"
                );
            }
            let target_name = target
                .strip_prefix(&root)?
                .to_str()
                .context("npm link target is not UTF-8")?;
            identity.insert(
                format!("link:{relative}"),
                hex::encode(Sha256::digest(target_name.as_bytes())),
            );
            let expected = fs::symlink_metadata(&target)?;
            (target, expected)
        } else {
            (path.clone(), metadata)
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            identity.insert(
                format!("metadata:{relative}"),
                hex::encode(Sha256::digest(
                    format!("{}:{}:{}", expected.mode(), expected.uid(), expected.gid()).as_bytes(),
                )),
            );
        }
        if expected.is_dir() {
            ensure!(
                directories.insert(target.clone()),
                "npm implementation contains a directory alias or cycle"
            );
            identity.insert(
                format!("directory:{relative}"),
                hex::encode(Sha256::digest([])),
            );
            for entry in fs::read_dir(&path)? {
                ensure!(
                    entries + pending.len() < 16_384,
                    "Bundled npm implementation exceeds its entry limit"
                );
                pending.push(entry?.path());
            }
            continue;
        }
        ensure!(
            expected.is_file(),
            "npm implementation contains a special file"
        );
        let is_node = path == bin_node;
        let binary = is_node || path == bin_npm;
        #[cfg(unix)]
        if binary {
            use std::os::unix::fs::PermissionsExt as _;
            ensure!(
                expected.permissions().mode() & 0o111 != 0,
                "Managed Node/npm entry point is not executable"
            );
        }
        #[cfg(not(unix))]
        let _ = binary;
        let limit = if is_node {
            512 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };
        ensure!(
            expected.len() <= limit,
            "npm implementation file exceeds its byte limit"
        );
        let mut file = open_regular_nofollow(&target)?;
        let opened = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                opened.dev() == expected.dev() && opened.ino() == expected.ino(),
                "npm implementation changed while opening it"
            );
        }
        let mut bytes = 0u64;
        let mut digest = Sha256::new();
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            bytes += count as u64;
            ensure!(
                bytes <= limit,
                "npm implementation grew beyond its byte limit"
            );
            if !is_node {
                npm_bytes += count as u64;
                ensure!(
                    npm_bytes <= 128 * 1024 * 1024,
                    "Bundled npm implementation exceeds 128 MiB"
                );
            }
            digest.update(&buffer[..count]);
        }
        let after = file.metadata()?;
        let path_unchanged = if is_symlink {
            path.canonicalize()? == target
        } else {
            let current = fs::symlink_metadata(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                !current.is_symlink()
                    && current.dev() == opened.dev()
                    && current.ino() == opened.ino()
            }
            #[cfg(not(unix))]
            {
                !current.is_symlink()
            }
        };
        ensure!(
            bytes == opened.len()
                && after.len() == opened.len()
                && after.modified()? == opened.modified()?
                && path_unchanged,
            "npm implementation changed while hashing it"
        );
        identity.insert(relative, hex::encode(digest.finalize()));
    }
    ensure!(
        identity.contains_key("bin/node")
            && identity.contains_key("bin/npm")
            && identity.contains_key("lib/node_modules/npm/package.json"),
        "Managed Node/npm content identity is incomplete"
    );
    Ok(identity)
}

fn validate_public_tarball_entry(
    name: &str,
    version: &str,
    resolved: &str,
    integrity: &str,
    require_sha512: bool,
) -> Result<()> {
    exact_version(version)?;
    let basename = name
        .rsplit('/')
        .next()
        .context("npm package has no basename")?;
    ensure!(
        resolved == format!("https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz"),
        "npm lock tarball does not bind its public registry package and version"
    );
    if require_sha512 {
        ensure!(
            integrity.starts_with("sha512-") && super::project_lock::valid_integrity(integrity),
            "npm lock requires valid SHA-512 integrity"
        );
    } else {
        ensure!(
            super::project_lock::valid_integrity(integrity),
            "npm lock has invalid integrity"
        );
    }
    Ok(())
}

fn exact_version(version: &str) -> Result<()> {
    ensure!(version.len() <= 160, "npm version exceeds its limit");
    let parsed =
        semver::Version::parse(version).context("npm requires an exact semantic version")?;
    ensure!(
        parsed.to_string() == version,
        "npm version is not canonical"
    );
    Ok(())
}

pub(crate) fn registry_name(name: &str) -> bool {
    let part = |value: &str| {
        !value.is_empty()
            && !value.starts_with(['.', '_', '-'])
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
            })
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, name)| part(scope) && part(name)),
            None => part(name),
        }
}

/// Project locks can contain private registries and workspace links alongside
/// public dependencies. Only submit identities bound to a public tarball.
#[cfg(test)]
pub(crate) fn project_coordinates(bytes: &[u8]) -> Result<(ProjectCoordinates, bool)> {
    project_coordinates_with_workspaces(bytes, &BTreeMap::new())
}

pub(crate) fn project_coordinates_with_workspaces(
    bytes: &[u8],
    local_workspaces: &BTreeMap<String, String>,
) -> Result<(ProjectCoordinates, bool)> {
    ensure!(
        bytes.len() <= super::project_lock::MAX_METADATA_BYTES,
        "npm lock exceeds its byte limit"
    );
    let mut public = std::collections::BTreeSet::new();
    let Ok(lock) = serde_json::from_slice::<RawLock>(bytes) else {
        return Ok((public, true));
    };
    if !matches!(lock.lockfile_version, 2 | 3) {
        return Ok((public, true));
    }
    let mut incomplete = !lock.packages.contains_key("");
    for (path, entry) in &lock.packages {
        if path.is_empty() {
            continue;
        }
        if !entry.link
            && entry.resolved.is_none()
            && entry.integrity.is_none()
            && local_workspaces
                .get(path)
                .is_some_and(|declared| entry.name.as_deref().is_none_or(|name| name == declared))
        {
            continue;
        }
        let Some(relative) = path.strip_prefix("node_modules/") else {
            incomplete = true;
            continue;
        };
        if entry.link
            && let Some(target_path) = entry.resolved.as_deref()
            && lock.packages.contains_key(target_path)
            && local_workspaces
                .get(target_path)
                .is_some_and(|declared| declared == relative)
        {
            continue;
        }
        let installed = relative.rsplit("/node_modules/").next().unwrap_or_default();
        let name = entry.name.as_deref().unwrap_or(installed);
        let version = entry.version.as_deref().unwrap_or_default();
        let resolved = entry.resolved.as_deref().unwrap_or_default();
        let integrity = entry.integrity.as_deref().unwrap_or_default();
        if entry.link
            || !relative.split("/node_modules/").all(registry_name)
            || !registry_name(name)
            || validate_public_tarball_entry(name, version, resolved, integrity, false).is_err()
        {
            incomplete = true;
            continue;
        }
        public.insert((name.to_owned(), version.to_owned()));
        ensure!(
            public.len() <= MAX_LOCK_PACKAGES,
            "Project exceeds the dependency review limit"
        );
    }
    Ok((public, incomplete))
}

type ProjectCoordinates = std::collections::BTreeSet<(String, String)>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLock {
    lockfile_version: u32,
    #[serde(deserialize_with = "super::project_lock::unique_map")]
    packages: BTreeMap<String, RawPackage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPackage {
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    optional: bool,
    #[serde(default, deserialize_with = "super::project_lock::unique_map")]
    dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "super::project_lock::unique_map")]
    optional_dependencies: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[cfg(unix)]
    fn manager_tree(root: &std::path::Path) {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("lib/node_modules/npm/lib")).unwrap();
        std::fs::write(root.join("bin/node"), b"node").unwrap();
        std::fs::set_permissions(
            root.join("bin/node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(
            root.join("lib/node_modules/npm/lib/cli.js"),
            b"module.exports = 1;\n",
        )
        .unwrap();
        std::fs::set_permissions(
            root.join("lib/node_modules/npm/lib/cli.js"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(
            root.join("lib/node_modules/npm/package.json"),
            br#"{"version":"11.15.0"}"#,
        )
        .unwrap();
        symlink("../lib/node_modules/npm/lib/cli.js", root.join("bin/npm")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn manager_identity_binds_imported_code_metadata_and_internal_link_targets() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        manager_tree(root);
        let imported = root.join("lib/node_modules/npm/lib/cli.js");
        std::fs::hard_link(&imported, imported.with_file_name("alias.js")).unwrap();
        let original = manager_identity(root).unwrap();
        assert_eq!(original["bin/node"], hex::encode(Sha256::digest(b"node")));
        std::fs::write(&imported, b"module.exports = 2;\n").unwrap();
        assert_ne!(manager_identity(root).unwrap(), original);
        std::fs::write(&imported, b"module.exports = 1;\n").unwrap();
        assert_eq!(manager_identity(root).unwrap(), original);
        std::fs::write(
            root.join("lib/node_modules/npm/package.json"),
            br#"{"version":"11.16.0"}"#,
        )
        .unwrap();
        let before = manager_identity(root).unwrap();
        assert_ne!(before, original);
        std::fs::remove_file(root.join("bin/npm")).unwrap();
        std::os::unix::fs::symlink("../lib/node_modules/npm/lib/alias.js", root.join("bin/npm"))
            .unwrap();
        let after = manager_identity(root).unwrap();
        assert_eq!(before["bin/npm"], after["bin/npm"]);
        assert_ne!(before["link:bin/npm"], after["link:bin/npm"]);
    }

    #[cfg(unix)]
    #[test]
    fn manager_identity_rejects_external_links_and_directory_cycles() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("node");
        manager_tree(&root);
        let external = directory.path().join("external.js");
        std::fs::write(&external, b"unreviewed").unwrap();
        let imported = root.join("lib/node_modules/npm/lib/external.js");
        symlink(&external, &imported).unwrap();
        assert!(manager_identity(&root).is_err());
        std::fs::remove_file(&imported).unwrap();
        symlink("..", root.join("lib/node_modules/npm/lib/cycle")).unwrap();
        assert!(manager_identity(&root).is_err());
        std::fs::remove_file(root.join("lib/node_modules/npm/lib/cycle")).unwrap();

        // Symlink inside npm pointing inside release root but outside npm package dir must fail.
        let escape_pkg = root.join("lib/node_modules/npm/lib/escape_pkg.js");
        symlink(root.join("bin/node"), &escape_pkg).unwrap();
        assert!(manager_identity(&root).is_err());
        std::fs::remove_file(&escape_pkg).unwrap();

        // Symlink for bin/node inside the release root is permitted (not subject to npm-dir check).
        let node_real = root.join("bin/node-real");
        std::fs::rename(root.join("bin/node"), &node_real).unwrap();
        symlink("node-real", root.join("bin/node")).unwrap();
        assert!(manager_identity(&root).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn manager_identity_rejects_special_files_and_oversized_content_before_reading() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir_in("/var/tmp").unwrap();
        let root = directory.path();
        manager_tree(root);
        let fifo = root.join("lib/node_modules/npm/lib/pipe");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert!(manager_identity(root).is_err());
        std::fs::remove_file(&fifo).unwrap();
        let oversized = root.join("lib/node_modules/npm/lib/oversized");
        std::fs::File::create(&oversized)
            .unwrap()
            .set_len(32 * 1024 * 1024 + 1)
            .unwrap();
        assert!(manager_identity(root).is_err());
        std::fs::remove_file(oversized).unwrap();
        std::fs::set_permissions(
            root.join("bin/node"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(manager_identity(root).is_err());
    }

    fn spec() -> NpmSpec {
        NpmSpec {
            name: "app".into(),
            version: Some("1.0.0".into()),
        }
    }

    fn package(name: &str, version: &str) -> Value {
        json!({
            "version": version,
            "resolved": format!("https://registry.npmjs.org/{name}/-/{}-{version}.tgz", name.rsplit('/').next().unwrap()),
            "integrity": format!("sha512-{}", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="),
        })
    }

    fn lock() -> Value {
        let mut document = json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": {"app": "1.0.0"} },
                "node_modules/app": package("app", "1.0.0"),
                "node_modules/app/node_modules/@scope/dep": package("@scope/dep", "2.3.4-beta.1"),
                "node_modules/optional-dep": package("optional-dep", "4.5.6"),
            }
        });
        document["packages"]["node_modules/app"]["dependencies"] =
            json!({"@scope/dep":"2.3.4-beta.1"});
        document["packages"]["node_modules/app/node_modules/@scope/dep"]["optionalDependencies"] =
            json!({"optional-dep":"4.5.6"});
        document["packages"]["node_modules/optional-dep"]["optional"] = json!(true);
        document
    }

    #[test]
    fn project_review_excludes_private_and_linked_entries_without_losing_public_dependencies()
    -> Result<()> {
        let mut document = lock();
        let (clean, unknown) = project_coordinates(&serde_json::to_vec(&document)?)?;
        assert_eq!(clean.len(), 3);
        assert!(clean.contains(&("@scope/dep".to_owned(), "2.3.4-beta.1".to_owned())));
        assert!(!unknown);
        document["packages"]["node_modules/private"] =
            json!({"version":"1.0.0","resolved":"https://registry.internal/private.tgz"});
        document["packages"]["node_modules/link"] = json!({"link":true,"resolved":"../workspace"});
        let (mixed, unknown) = project_coordinates(&serde_json::to_vec(&document)?)?;
        assert!(unknown);
        assert_eq!(clean, mixed);

        // Oversized project lock must be rejected before parsing.
        let oversized = vec![b' '; crate::core::security::project_lock::MAX_METADATA_BYTES + 1];
        assert!(project_coordinates(&oversized).is_err());

        // Duplicate JSON keys in packages/dependencies must fail closed (RFC 8259 §4, CWE-436).
        let dup_packages = br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a":{"version":"2.0.0"}}}"#;
        assert!(project_coordinates(dup_packages)?.1);
        assert!(NpmLock::parse(dup_packages, &spec()).is_err());
        Ok(())
    }

    #[test]
    fn exact_scoped_selectors_preserve_registry_identity() -> Result<()> {
        assert_eq!(
            NpmSpec::parse("@scope/name@1.2.3-beta.1")?,
            NpmSpec {
                name: "@scope/name".into(),
                version: Some("1.2.3-beta.1".into())
            }
        );
        assert_eq!(NpmSpec::parse("@scope/name")?.version, None);
        assert_eq!(
            NpmSpec::parse("lodash@4.17.20")?.version.as_deref(),
            Some("4.17.20")
        );
        for invalid in [
            "",
            "../app",
            "https://registry.npmjs.org/app",
            "user/repo",
            "app@latest",
            "app@^1.0.0",
            "app@1",
            "app@v1.0.0",
            "app@npm:other@1.0.0",
            "@scope/name/extra",
            "-app",
            ".app",
            "app\n",
            "@scope/name@1.0.0@2.0.0",
        ] {
            assert!(NpmSpec::parse(invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[test]
    fn lock_review_keeps_nested_and_optional_exact_coordinates() -> Result<()> {
        let bytes = serde_json::to_vec(&lock())?;
        let reviewed = NpmLock::parse(&bytes, &spec())?;
        assert_eq!(reviewed.packages.len(), 3);
        assert_eq!(
            reviewed.packages["node_modules/app/node_modules/@scope/dep"].name,
            "@scope/dep"
        );
        assert_eq!(
            reviewed.packages["node_modules/app/node_modules/@scope/dep"].version,
            "2.3.4-beta.1"
        );
        assert_eq!(
            reviewed.packages["node_modules/optional-dep"].version,
            "4.5.6"
        );
        assert_eq!(reviewed.sha256.len(), 64);
        let mut changed = lock();
        changed["packages"]["node_modules/optional-dep"]["optional"] = json!(false);
        assert_ne!(
            NpmLock::parse(&serde_json::to_vec(&changed)?, &spec())?.sha256,
            reviewed.sha256
        );
        Ok(())
    }

    #[test]
    fn lock_refuses_aliases_links_foreign_tarballs_and_weak_integrities() -> Result<()> {
        for (field, value) in [
            ("name", json!("another-package")),
            ("version", json!("^1.0.0")),
            ("link", json!(true)),
            ("resolved", json!("file:../../escape.tgz")),
            ("resolved", json!("https://evil.test/app/-/app-1.0.0.tgz")),
            (
                "resolved",
                json!("https://registry.npmjs.org/other/-/other-1.0.0.tgz"),
            ),
            (
                "resolved",
                json!("https://registry.npmjs.org/app/-/app-1.0.0.tgz?redirect=evil"),
            ),
            ("integrity", json!("sha1-AQID")),
            ("integrity", json!("sha512-AQID")),
            ("integrity", json!(null)),
        ] {
            let mut document = lock();
            document["packages"]["node_modules/app"][field] = value;
            assert!(
                NpmLock::parse(&serde_json::to_vec(&document)?, &spec()).is_err(),
                "{field}: {document}"
            );
        }
        for path in [
            "../node_modules/escape",
            "node_modules/app/../escape",
            "/node_modules/app",
            "node_modules/@scope",
            "node_modules/app/not-node_modules/dep",
        ] {
            let mut document = lock();
            document["packages"][path] = package("escape", "1.0.0");
            assert!(
                NpmLock::parse(&serde_json::to_vec(&document)?, &spec()).is_err(),
                "{path}"
            );
        }
        Ok(())
    }

    #[test]
    fn lock_requires_the_requested_root_and_complete_bounded_inventory() -> Result<()> {
        for path in ["", "node_modules/app", "node_modules/optional-dep"] {
            let mut document = lock();
            document["packages"]
                .as_object_mut()
                .unwrap()
                .remove(path)
                .unwrap();
            assert!(
                NpmLock::parse(&serde_json::to_vec(&document)?, &spec()).is_err(),
                "missing lock entry {path:?}"
            );
        }
        let mut document = lock();
        document["lockfileVersion"] = json!(2);
        assert!(NpmLock::parse(&serde_json::to_vec(&document)?, &spec()).is_err());
        let mut requested = spec();
        requested.version = Some("1.0.1".into());
        assert!(NpmLock::parse(&serde_json::to_vec(&lock())?, &requested).is_err());
        let mut bytes = serde_json::to_vec(&lock())?;
        bytes.resize(16 * 1024 * 1024 + 1, b' ');
        assert!(NpmLock::parse(&bytes, &spec()).is_err());
        let mut missing = lock();
        missing["packages"]["node_modules/app"]["dependencies"]["unresolved"] = json!("1.0.0");
        assert!(NpmLock::parse(&serde_json::to_vec(&missing)?, &spec()).is_err());
        Ok(())
    }

    fn materialize_fixture(staging: &std::path::Path, reviewed: &NpmLock) -> Result<()> {
        std::fs::create_dir_all(staging.join("node_modules/.bin"))?;
        std::fs::write(staging.join("node_modules/.package-lock.json"), b"{}")?;
        for (path, package) in &reviewed.packages {
            let directory = staging.join(path);
            std::fs::create_dir_all(&directory)?;
            let bytes =
                serde_json::to_vec(&json!({"name":package.name,"version":package.version}))?;
            std::fs::write(directory.join("package.json"), bytes)?;
        }
        Ok(())
    }

    #[test]
    fn materialized_tree_allows_only_optional_packages_to_be_absent() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let reviewed = NpmLock::parse(&serde_json::to_vec(&lock())?, &spec())?;
        materialize_fixture(staging.path(), &reviewed)?;
        std::fs::remove_dir_all(staging.path().join("node_modules/optional-dep"))?;
        reviewed.verify_installed(staging.path(), &spec())?;
        let nested = "node_modules/app/node_modules/@scope/dep";
        std::fs::remove_dir_all(staging.path().join(nested))?;
        let error = reviewed
            .verify_installed(staging.path(), &spec())
            .unwrap_err();
        assert!(error.to_string().contains(nested));
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn literal_backslashes_cannot_substitute_for_nested_packages() {
        let reviewed = NpmLock::parse(&serde_json::to_vec(&lock()).expect("json"), &spec())
            .expect("parse lock");
        let staging = tempfile::tempdir().expect("tempdir");
        materialize_fixture(staging.path(), &reviewed).expect("materialize");
        std::fs::rename(
            staging
                .path()
                .join("node_modules/app/node_modules/@scope/dep"),
            staging
                .path()
                .join(r"node_modules/app\node_modules\@scope\dep"),
        )
        .expect("rename");
        assert!(reviewed.verify_installed(staging.path(), &spec()).is_err());
    }

    #[test]
    fn unsupported_lockfile_version_reports_incomplete() {
        let (coords, incomplete) =
            project_coordinates(br#"{"lockfileVersion":1,"packages":{}}"#).expect("v1 lock");
        assert!(coords.is_empty());
        assert!(incomplete);
    }

    #[test]
    fn installed_optional_parent_still_requires_its_dependencies() -> Result<()> {
        let mut document = lock();
        let child = "node_modules/child";
        document["packages"][child] = package("child", "1.2.3");
        document["packages"][child]["optional"] = json!(true);
        document["packages"]["node_modules/optional-dep"]["dependencies"] =
            json!({"child": "1.2.3"});
        let reviewed = NpmLock::parse(&serde_json::to_vec(&document)?, &spec())?;
        let staging = tempfile::tempdir()?;
        materialize_fixture(staging.path(), &reviewed)?;
        std::fs::remove_dir_all(staging.path().join(child))?;
        let error = reviewed
            .verify_installed(staging.path(), &spec())
            .unwrap_err();
        assert!(error.to_string().contains(child));
        std::fs::remove_dir_all(staging.path().join("node_modules/optional-dep"))?;
        reviewed.verify_installed(staging.path(), &spec())
    }

    #[test]
    fn materialized_versions_must_match_the_reviewed_coordinates() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let reviewed = NpmLock::parse(&serde_json::to_vec(&lock())?, &spec())?;
        materialize_fixture(staging.path(), &reviewed)?;
        reviewed.verify_installed(staging.path(), &spec())?;
        std::fs::write(
            staging.path().join("node_modules/app/package.json"),
            br#"{"name":"app","version":"9.0.0"}"#,
        )
        .expect("write the changed-version fixture");
        assert!(reviewed.verify_installed(staging.path(), &spec()).is_err());
        Ok(())
    }

    #[test]
    fn materialized_tree_refuses_unreviewed_packages_and_redirected_directories() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let reviewed = NpmLock::parse(&serde_json::to_vec(&lock())?, &spec())?;
        materialize_fixture(staging.path(), &reviewed)?;
        let extra = staging.path().join("node_modules/unreviewed");
        std::fs::create_dir(&extra)?;
        std::fs::write(
            extra.join("package.json"),
            br#"{"name":"unreviewed","version":"1.0.0"}"#,
        )
        .expect("write the unreviewed-package fixture");
        assert!(reviewed.verify_installed(staging.path(), &spec()).is_err());
        std::fs::remove_dir_all(&extra)?;
        let installed = staging.path().join("node_modules/app");
        std::fs::rename(&installed, staging.path().join("saved-app"))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(staging.path().join("saved-app"), &installed)?;
        assert!(reviewed.verify_installed(staging.path(), &spec()).is_err());
        Ok(())
    }

    #[test]
    fn filesystem_failure_cannot_become_an_absent_optional_inventory() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let bytes = serde_json::to_vec(&lock())?;
        let reviewed = NpmLock::parse(&bytes, &spec())?;
        materialize_fixture(staging.path(), &reviewed)?;
        let failed = staging.path().join("node_modules/app/node_modules");
        let error = reviewed
            .verify_installed_with(staging.path(), &spec(), &|path| {
                if path == failed {
                    Err(std::io::Error::other("nested inventory I/O failure"))
                } else {
                    std::fs::symlink_metadata(path)
                }
            })
            .expect_err("an I/O failure cannot be treated as an absent dependency directory");
        assert!(error.to_string().contains("nested inventory I/O failure"));
        Ok(())
    }

    #[test]
    fn metadata_reads_enforce_bounds_and_reject_special_files_without_blocking() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("metadata");
        std::fs::write(&path, b"12345678")?;
        assert_eq!(read_metadata(&path, 8)?, b"12345678");
        let limit_err = read_metadata(&path, 4).expect_err("oversized metadata must fail");
        assert_eq!(
            limit_err.to_string(),
            "Metadata file exceeds its byte limit"
        );
        assert!(read_metadata(directory.path(), 8).is_err());
        #[cfg(unix)]
        {
            let link = directory.path().join("link");
            std::os::unix::fs::symlink(&path, &link)?;
            assert!(read_metadata(&link, 8).is_err());
            let pipe_directory = tempfile::tempdir_in("/var/tmp")?;
            let pipe = pipe_directory.path().join("pipe");
            nix::unistd::mkfifo(
                &pipe,
                nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
            )
            .expect("create the native FIFO fixture");
            assert!(read_metadata(&pipe, 8).is_err());
        }
        Ok(())
    }

    #[test]
    fn project_coordinates_enforces_exact_max_lock_packages_bound() -> Result<()> {
        let mut packages = serde_json::Map::new();
        packages.insert(String::new(), json!({}));
        for index in 0..MAX_LOCK_PACKAGES {
            let name = format!("pkg-{index}");
            packages.insert(format!("node_modules/{name}"), package(&name, "1.0.0"));
        }
        let at_limit = json!({ "lockfileVersion": 3, "packages": packages });
        let (coords, incomplete) = project_coordinates(&serde_json::to_vec(&at_limit)?)?;
        assert_eq!(coords.len(), MAX_LOCK_PACKAGES);
        assert!(!incomplete);

        let mut over_limit = at_limit;
        over_limit["packages"]["node_modules/pkg-overflow"] = package("pkg-overflow", "1.0.0");
        assert!(project_coordinates(&serde_json::to_vec(&over_limit)?).is_err());
        Ok(())
    }
}
