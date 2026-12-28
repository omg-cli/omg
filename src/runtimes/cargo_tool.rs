//! Review the exact packaged crates.io graph before invoking a Rust build.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::package_manager::{ManagedRuntime, ReviewedTool};
use super::tool_artifacts as artifacts;
use crate::core::security::vulnerability::VulnerabilitySource;
use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

#[derive(Deserialize)]
struct Lock {
    package: Vec<LockedCrate>,
}
#[derive(Deserialize)]
struct LockedCrate {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn crate_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
fn selector(request: &str) -> Result<(&str, String)> {
    let (name, version) = request
        .rsplit_once('@')
        .map_or((request, None), |(name, version)| (name, Some(version)));
    ensure!(crate_name(name), "Expected a crates.io package name");
    let version = match version {
        Some(version) => {
            let parsed = semver::Version::parse(version)?;
            ensure!(
                parsed.to_string() == version,
                "Cargo version must be exact and canonical"
            );
            format!("={version}")
        }
        None => "*".into(),
    };
    Ok((name, version))
}
pub(crate) fn validate_request(request: &str) -> Result<()> {
    selector(request).map(|_| ())
}
fn public_source(source: &str) -> bool {
    matches!(
        source,
        "registry+https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
    )
}

fn inventory(
    bytes: &[u8],
    root: &str,
    version: &str,
) -> Result<(
    Vec<SecurityPackage>,
    BTreeMap<(String, String), String>,
    Vec<String>,
)> {
    let lock: Lock = toml::from_str(std::str::from_utf8(bytes)?)?;
    ensure!(
        !lock.package.is_empty() && lock.package.len() <= 4096,
        "Cargo lock inventory exceeds its bound"
    );
    let mut packages = BTreeMap::new();
    let mut checksums = BTreeMap::new();
    let mut gaps = Vec::new();
    let mut has_root = false;
    for item in lock.package {
        ensure!(crate_name(&item.name), "Invalid Cargo lock crate identity");
        let parsed = semver::Version::parse(&item.version)?;
        ensure!(
            parsed.to_string() == item.version,
            "Cargo lock version is not exact"
        );
        let selected = item.name == root && item.version == version && item.source.is_none();
        has_root |= selected;
        let known = selected || item.source.as_deref().is_some_and(public_source);
        if !known {
            gaps.push(format!(
                "Cargo dependency {} {} has no public crates.io source identity",
                item.name, item.version
            ));
        }
        if !selected && known {
            let checksum = item
                .checksum
                .context("Cargo registry dependency has no SHA-256 checksum")?;
            ensure!(
                checksum.len() == 64
                    && checksum
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
                "Invalid Cargo registry checksum"
            );
            checksums.insert((item.name.clone(), item.version.clone()), checksum);
        }
        let key = (item.name.clone(), item.version.clone());
        ensure!(
            packages
                .insert(
                    key,
                    SecurityPackage {
                        origin: if known {
                            SecurityOrigin::CargoRegistry
                        } else {
                            SecurityOrigin::Unknown
                        },
                        name: item.name,
                        version: item.version,
                        advisory_source: None,
                        architecture: None,
                        description: String::new(),
                        licenses: vec![]
                    }
                )
                .is_none(),
            "Cargo lock contains ambiguous duplicate coordinates"
        );
    }
    ensure!(has_root, "Cargo lock omits the selected local crate");
    Ok((packages.into_values().collect(), checksums, gaps))
}

fn configuration_free_directory(cargo_home: &Path) -> Result<&'static Path> {
    for directory in [Path::new("/.cargo"), cargo_home] {
        for name in ["config", "config.toml"] {
            let path = directory.join(name);
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("Could not inspect Cargo configuration"),
                Ok(_) => anyhow::bail!(
                    "Frozen Cargo admission requires configuration-free execution: {}",
                    path.display()
                ),
            }
        }
    }
    // Cargo discovers configuration from its working directory's ancestors.
    Ok(Path::new("/"))
}

fn command(
    runtime: &ManagedRuntime,
    staging: &Path,
    request: &str,
    work: &Path,
) -> Result<std::process::Command> {
    let mut command = crate::cli::tool::secured_manager_command(
        runtime.command_path("cargo")?,
        staging,
        "cargo",
        request,
    )?;
    command
        .current_dir(configuration_free_directory(&work.join("cargo-home"))?)
        .env("CARGO_HOME", work.join("cargo-home"))
        .env("CARGO_TARGET_DIR", work.join("target"))
        .env("RUSTC", runtime.command_path("rustc")?)
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("RUSTUP_HOME", work.join("unused-rustup-home"))
        .env("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "sparse")
        .env(
            "CARGO_REGISTRIES_CRATES_IO_INDEX",
            "sparse+https://index.crates.io/",
        );
    Ok(command)
}

fn checked_cache_archive(
    cache: &Path,
    name: &str,
    version: &str,
    expected: &str,
) -> Result<PathBuf> {
    let base = cache.join("registry/cache");
    let mut found = None;
    for index in fs::read_dir(&base)? {
        let index = index?;
        ensure!(
            index.file_type()?.is_dir(),
            "Cargo registry cache is redirected"
        );
        let path = index.path().join(format!("{name}-{version}.crate"));
        if path.try_exists()? {
            ensure!(
                found.is_none(),
                "Cargo checksum cache contains ambiguous archives"
            );
            ensure!(
                super::security::file_digest(&path, 128 * 1024 * 1024)?.0 == expected,
                "Cargo downloaded archive differs from its reviewed registry checksum"
            );
            found = Some(path);
        }
    }
    found.context("Cargo did not fetch a checksum-bound locked dependency")
}

fn copy_verified_archive(
    archive: &Path,
    checksum: &str,
    destination: &mut fs::File,
    limit: u64,
) -> Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::io::{Read as _, Write as _};

    let mut open = fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let mut input = open.open(archive)?;
    let before = input.metadata()?;
    ensure!(
        before.is_file() && before.len() <= limit,
        "Cargo archive is not a bounded regular file"
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut count = 0_u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        count += read as u64;
        ensure!(count <= limit, "Cargo archive exceeds its byte budget");
        hasher.update(&buffer[..read]);
        destination.write_all(&buffer[..read])?;
    }
    destination.flush()?;
    let after = input.metadata()?;
    #[cfg(unix)]
    ensure!(
        super::common::fstat_identity(&before) == super::common::fstat_identity(&after),
        "Cargo archive changed while being copied"
    );
    ensure!(
        before.modified()? == after.modified()? && count == after.len(),
        "Cargo archive changed while being copied"
    );
    ensure!(
        hex::encode(hasher.finalize()) == checksum,
        "Cargo archive changed before source verification"
    );
    Ok(())
}

fn extract_verified_archive(
    archive: &Path,
    checksum: &str,
    destination: &Path,
    prefix: &str,
    work: &Path,
) -> Result<BTreeMap<PathBuf, String>> {
    let mut private = tempfile::Builder::new()
        .prefix("crate-")
        .tempfile_in(work)?;
    copy_verified_archive(archive, checksum, private.as_file_mut(), 128 * 1024 * 1024)?;
    super::common::extract_component_tar_gz(
        private.path(),
        destination,
        1024 * 1024 * 1024,
        &|path| {
            use std::path::Component;
            let components = path.components().collect::<Vec<_>>();
            ensure!(
                !components.is_empty()
                    && components
                        .iter()
                        .all(|part| matches!(part, Component::Normal(_))),
                "Cargo archive contains an unsafe path"
            );
            ensure!(
                components[0].as_os_str() == std::ffi::OsStr::new(prefix),
                "Cargo archive has a different crate root"
            );
            let relative = components[1..].iter().collect::<PathBuf>();
            Ok((!relative.as_os_str().is_empty()).then_some(relative))
        },
    )?;
    source_files(destination, false)
}

fn source_files(root: &Path, cargo_markers: bool) -> Result<BTreeMap<PathBuf, String>> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeMap::new();
    let mut count = 0;
    while let Some(directory) = pending.pop() {
        for child in fs::read_dir(directory)? {
            let child = child?;
            count += 1;
            ensure!(
                count <= 200_000,
                "Cargo extracted source exceeds its entry bound"
            );
            let path = child.path();
            let relative = path.strip_prefix(root)?.to_owned();
            if cargo_markers
                && (relative == Path::new(".cargo-ok")
                    || relative == Path::new(".cargo-checksum.json"))
            {
                continue;
            }
            let kind = child.file_type()?;
            if kind.is_dir() {
                pending.push(path);
            } else {
                ensure!(
                    kind.is_file(),
                    "Cargo packaged source contains a link or special file"
                );
                files.insert(
                    relative,
                    super::security::file_digest(&path, 128 * 1024 * 1024)?.0,
                );
            }
        }
    }
    Ok(files)
}

fn verify_extracted_archive(
    cache: &Path,
    archive: &Path,
    checksum: &str,
    name: &str,
    version: &str,
    work: &Path,
) -> Result<PathBuf> {
    let private = tempfile::Builder::new()
        .prefix("verified-crate-")
        .tempdir_in(work)?;
    let prefix = format!("{name}-{version}");
    let expected = extract_verified_archive(archive, checksum, private.path(), &prefix, work)?;
    let mut found = None;
    for index in fs::read_dir(cache.join("registry/src"))? {
        let index = index?;
        ensure!(
            index.file_type()?.is_dir(),
            "Cargo source index is redirected"
        );
        let path = index.path().join(&prefix);
        if path.try_exists()? {
            ensure!(
                found.is_none() && fs::symlink_metadata(&path)?.is_dir(),
                "Cargo extracted source is ambiguous or redirected"
            );
            ensure!(
                source_files(&path, true)? == expected,
                "Cargo extracted dependency differs from its checksum-bound archive"
            );
            found = Some(path.join("Cargo.toml").canonicalize()?);
        }
    }
    found.context("Cargo dependency has no verified extracted source")
}

fn reject_config(source: &Path) -> Result<()> {
    ensure!(
        !fs::symlink_metadata(source)?.file_type().is_symlink(),
        "Cargo source tree contains a symlink; frozen admission requires symlink-free source"
    );
    let mut pending = vec![source.to_path_buf()];
    let mut count = 0;
    while let Some(directory) = pending.pop() {
        for item in fs::read_dir(directory)? {
            let item = item?;
            count += 1;
            ensure!(count <= 200_000, "Cargo source inventory exceeds its bound");
            let file_type = item.file_type()?;
            ensure!(
                !file_type.is_symlink(),
                "Cargo source tree contains a symlink; frozen admission requires symlink-free source"
            );
            let path = item.path();
            let is_config_name = {
                let name = item.file_name();
                let bytes = name.as_encoded_bytes();
                bytes.eq_ignore_ascii_case(b"config") || bytes.eq_ignore_ascii_case(b"config.toml")
            };
            let in_cargo_dir = path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|dir| dir.as_encoded_bytes().eq_ignore_ascii_case(b".cargo"));
            ensure!(
                !(is_config_name && in_cargo_dir),
                "Publisher Cargo configuration can execute wrappers or redirect registry sources; frozen admission requires configuration-free source"
            );
            if file_type.is_dir() {
                pending.push(path);
            }
        }
    }
    Ok(())
}

pub(crate) fn install_reviewed(
    request: &str,
    staging: &Path,
    destination: &Path,
    tools: &Path,
    source: Arc<dyn VulnerabilitySource>,
    security: &super::security::RuntimeSecurity,
) -> Result<Box<dyn ReviewedTool>> {
    ensure!(
        !crate::cli::tool::host_environment_is_allowed("cargo", request),
        "Private Cargo configuration is UNKNOWN and cannot supply a public frozen graph"
    );
    let (name, requirement) = selector(request)?;
    let runtime = ManagedRuntime::open("rust", tools, security)?;
    let owner = tempfile::Builder::new()
        .prefix(".cargo-review-")
        .tempdir_in(staging)?;
    let work = owner.path();
    let plan = work.join("plan");
    fs::create_dir_all(plan.join("src"))?;
    fs::write(plan.join("src/lib.rs"), b"")?;
    fs::write(
        plan.join("Cargo.toml"),
        format!(
            "[package]\nname=\"omg-admission-plan\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\n{name}=\"{requirement}\"\n"
        ),
    )?;
    runtime.verify()?;
    let mut metadata = command(&runtime, staging, request, work)?;
    metadata
        .args(["metadata", "--format-version=1", "--manifest-path"])
        .arg(plan.join("Cargo.toml"));
    let _: serde_json::Value = serde_json::from_slice(&artifacts::run(
        metadata,
        "Cargo metadata resolution",
        false,
    )?)?;
    let seed_lock: Lock = toml::from_str(std::str::from_utf8(&artifacts::read(
        &plan.join("Cargo.lock"),
        16 * 1024 * 1024,
    )?)?)?;
    ensure!(
        seed_lock.package.len() <= 4096,
        "Cargo initial lock exceeds its package bound"
    );
    let roots = seed_lock
        .package
        .iter()
        .filter(|item| {
            item.name == "omg-admission-plan" && item.version == "0.0.0" && item.source.is_none()
        })
        .collect::<Vec<_>>();
    ensure!(
        roots.len() == 1 && roots[0].dependencies.len() == 1,
        "Cargo initial lock omitted its sole direct registry dependency"
    );
    let direct = roots[0].dependencies[0]
        .split_whitespace()
        .collect::<Vec<_>>();
    ensure!(
        !direct.is_empty() && direct.len() <= 3 && direct[0] == name,
        "Cargo initial lock changed the requested direct dependency"
    );
    if let Some(origin) = direct.get(2) {
        ensure!(
            origin
                .strip_prefix('(')
                .and_then(|source| source.strip_suffix(')'))
                .is_some_and(public_source),
            "Cargo direct dependency selected a non-public registry"
        );
    }
    let required = semver::VersionReq::parse(&requirement)?;
    let selected = seed_lock
        .package
        .iter()
        .filter(|item| {
            item.name == name
                && item.source.as_deref().is_some_and(public_source)
                && direct.get(1).is_none_or(|version| *version == item.version)
                && semver::Version::parse(&item.version)
                    .is_ok_and(|version| required.matches(&version))
        })
        .collect::<Vec<_>>();
    ensure!(
        selected.len() == 1,
        "Cargo did not resolve one exact requested registry crate"
    );
    let version = selected[0].version.as_str();
    let checksum = selected[0]
        .checksum
        .as_deref()
        .context("Selected Cargo archive has no registry checksum")?;
    let cache = work.join("cargo-home");
    let archive = checked_cache_archive(&cache, name, version, checksum)?;
    let project = work.join("source");
    extract_verified_archive(
        &archive,
        checksum,
        &project,
        &format!("{name}-{version}"),
        work,
    )?;
    reject_config(&project)?;
    let generated = !project.join("Cargo.lock").try_exists()?;
    let mut metadata = command(&runtime, staging, request, work)?;
    metadata
        .args(["metadata", "--format-version=1", "--manifest-path"])
        .arg(project.join("Cargo.toml"));
    if !generated {
        metadata.arg("--locked");
    }
    runtime.verify()?;
    let resolved = artifacts::run(metadata, "Cargo locked dependency metadata", false)?;
    let lock = artifacts::read(&project.join("Cargo.lock"), 16 * 1024 * 1024)?;
    let (inventory, checksums, mut gaps) = inventory(&lock, name, version)?;
    if generated {
        gaps.push("The publisher did not include Cargo.lock; this exact frozen lock was generated by metadata resolution".into());
    }
    let mut fetch = command(&runtime, staging, request, work)?;
    fetch
        .args(["fetch", "--locked", "--manifest-path"])
        .arg(project.join("Cargo.toml"));
    artifacts::run(fetch, "Cargo locked source download", false)?;
    let root_manifest = project.join("Cargo.toml").canonicalize()?;
    let mut manifests = BTreeMap::from([((name, version), root_manifest)]);
    for ((name, version), checksum) in &checksums {
        let archive = checked_cache_archive(&cache, name, version, checksum)?;
        let manifest = verify_extracted_archive(&cache, &archive, checksum, name, version, work)?;
        manifests.insert((name.as_str(), version.as_str()), manifest);
    }
    let metadata: serde_json::Value = serde_json::from_slice(&resolved)?;
    let resolved_packages = metadata["packages"]
        .as_array()
        .context("Cargo omitted resolved source identities")?;
    ensure!(
        resolved_packages.len() <= 4096,
        "Cargo metadata package count exceeds its bound"
    );
    let owned = work.canonicalize()?;
    let lock_ids = inventory
        .iter()
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect::<BTreeSet<_>>();
    let mut resolved_root = false;
    let root = (name, version);
    for package in resolved_packages {
        let name = package["name"]
            .as_str()
            .context("Cargo metadata omitted crate name")?;
        let version = package["version"]
            .as_str()
            .context("Cargo metadata omitted crate version")?;
        ensure!(
            lock_ids.contains(&(name, version)),
            "Cargo resolved a source absent from the exact reviewed lock"
        );
        let manifest = Path::new(
            package["manifest_path"]
                .as_str()
                .context("Cargo metadata omitted manifest path")?,
        )
        .canonicalize()?;
        ensure!(
            manifest.starts_with(&owned),
            "Cargo local dependency escapes the isolated frozen source tree"
        );
        ensure!(
            manifests
                .get(&(name, version))
                .is_none_or(|expected| expected == &manifest),
            "Cargo resolved {name} {version} outside its verified crate"
        );
        resolved_root |= (name, version) == root;
        reject_config(manifest.parent().context("Cargo manifest has no parent")?)?;
    }
    ensure!(resolved_root, "Cargo metadata omitted the selected crate");
    let mut inputs = vec![
        project.clone(),
        cache.join("registry/src"),
        cache.join("registry/cache"),
    ];
    if cache.join("git").try_exists()? {
        inputs.push(cache.join("git"));
    }
    let seals = inputs
        .iter()
        .map(|path| artifacts::tree(path))
        .collect::<Result<Vec<_>>>()?;
    let graph = serde_json::json!({"crate":name,"version":version,"registry_sha256":checksum,"lock_sha256":artifacts::hash(&lock),"metadata_sha256":artifacts::hash(&resolved),"source_trees":seals});
    let context = artifacts::context("cargo", request, destination, &runtime, &graph, &gaps)?;
    let review = crate::core::security::package_review::review(
        &inventory,
        &context,
        &gaps,
        source.as_ref(),
    )?;
    runtime.verify()?;
    review.verify(source.as_ref())?;
    for (path, expected) in inputs.iter().zip(&seals) {
        ensure!(
            &artifacts::tree(path)? == expected,
            "Cargo source changed after advisory review"
        );
    }
    let mut install = command(&runtime, staging, request, work)?;
    install
        .args(["install", "--frozen", "--offline", "--locked", "--root"])
        .arg(staging)
        .arg("--path")
        .arg(&project);
    artifacts::run(install, "Cargo frozen reviewed build", true)?;
    for (path, expected) in inputs.iter().zip(&seals) {
        ensure!(
            &artifacts::tree(path)? == expected,
            "Cargo source changed while building"
        );
    }
    runtime.verify()?;
    review.verify(source.as_ref())?;
    crate::cli::tool::remove_dir_tree_writable(&owner.keep())?;
    crate::cli::tool::remove_manager_home(staging)?;
    artifacts::InstalledReview::finish("cargo", request, staging, runtime, review, source, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_execution_excludes_ancestor_and_private_home_configuration() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let cargo_home = owner.path().join("nested/cargo-home");
        fs::create_dir_all(&cargo_home)?;
        let invalid_home = owner.path().join("not-a-directory");
        fs::write(
            &invalid_home,
            b"regular file cannot contain Cargo configuration",
        )
        .expect("write non-directory Cargo configuration fixture");
        let error = configuration_free_directory(&invalid_home)
            .expect_err("Cargo configuration stat errors must refuse execution");
        assert!(format!("{error:#}").contains("Could not inspect Cargo configuration"));
        fs::create_dir(owner.path().join(".cargo"))?;
        fs::write(owner.path().join(".cargo/config.toml"), b"invalid TOML [")?;
        assert_eq!(configuration_free_directory(&cargo_home)?, Path::new("/"));
        for name in ["config", "config.toml"] {
            let config = cargo_home.join(name);
            fs::write(&config, b"[source.crates-io]\nreplace-with='private'\n")?;
            assert!(configuration_free_directory(&cargo_home).is_err());
            fs::remove_file(config)?;
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", cargo_home.join("config.toml"))?;
            assert!(configuration_free_directory(&cargo_home).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cargo_command_refuses_a_project_local_manager_before_spawn() -> Result<()> {
        use crate::runtimes::tool_artifacts::tests as fixtures;
        const NAME: &str = "runtimes::cargo_tool::tests::cargo_command_refuses_a_project_local_manager_before_spawn";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        let (owner, data, stage) = fixtures::fixture("rust", "cargo", fixtures::CARGO)?;
        fs::create_dir(owner.path().join(".git"))?;
        let runtime = ManagedRuntime::open(
            "rust",
            &owner.path().join("tools"),
            &crate::runtimes::security::RuntimeSecurity::fixture(),
        )
        .expect("open sealed Cargo fixture runtime");
        let original = std::env::current_dir()?;
        std::env::set_current_dir(owner.path())?;
        let result = command(&runtime, &stage, "fixture-tool", &data);
        std::env::set_current_dir(original)?;
        let error = result.expect_err("Project-local Cargo must not start");
        assert!(format!("{error:#}").contains("Refusing project-local cargo executable"));
        assert!(!data.join("phases").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cargo_owner_refuses_malformed_lock_and_checksum_valid_wrong_crate_root() -> Result<()> {
        use crate::runtimes::tool_artifacts::tests as fixtures;
        const SCRIPT: &str = r#"#!/bin/sh
set -eu
fixture=@FIXTURE@
previous=''
for argument in "$@"; do
  if [ "$previous" = '--manifest-path' ]; then manifest="$argument"; fi
  previous="$argument"
done
cp "$fixture/seed.lock" "$(dirname "$manifest")/Cargo.lock"
if [ -f "$fixture/tool-1.0.0.crate" ]; then
  mkdir -p "$CARGO_HOME/registry/cache/public"
  cp "$fixture/tool-1.0.0.crate" "$CARGO_HOME/registry/cache/public/fixture-tool-1.0.0.crate"
fi
printf '{}'
"#;
        for wrong_root in [false, true] {
            let (owner, data, stage) = fixtures::fixture("rust", "cargo", SCRIPT)?;
            if wrong_root {
                let (_, digest) = archive_fixture(&data)?;
                fs::write(data.join("seed.lock"), format!("[[package]]\nname='omg-admission-plan'\nversion='0.0.0'\ndependencies=['fixture-tool']\n[[package]]\nname='fixture-tool'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{digest}'\n")).expect("write wrong-root archive resolution fixture");
            } else {
                fs::write(data.join("seed.lock"), b"not valid TOML [")?;
            }
            let source = Arc::new(fixtures::TransitiveFinding::default());
            let result = install_reviewed(
                "fixture-tool@1.0.0",
                &stage,
                &owner.path().join("destination"),
                &owner.path().join("tools"),
                source.clone(),
                &crate::runtimes::security::RuntimeSecurity::fixture(),
            );
            let error = result
                .err()
                .context("Malformed Cargo source identity was admitted")?;
            if wrong_root {
                assert!(format!("{error:#}").contains("different crate root"));
            }
            assert!(source.seen.lock().unwrap().is_empty());
            assert!(!stage.join("bin").exists());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_plan_write_failure_never_starts_metadata_resolution() -> Result<()> {
        use crate::runtimes::tool_artifacts::tests as fixtures;
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        const NAME: &str = "runtimes::cargo_tool::tests::cargo_plan_write_failure_never_starts_metadata_resolution";
        if std::env::var("OMG_CARGO_PLAN_WRITE_CHILD").as_deref() != Ok("1") {
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", "trap '' XFSZ; exec \"$@\"", "sh"])
                .arg(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("OMG_CARGO_PLAN_WRITE_CHILD", "1")
                .output()?;
            assert!(output.status.success(), "{output:?}");
            return Ok(());
        }
        let (owner, data, stage) = fixtures::fixture("rust", "cargo", fixtures::CARGO)?;
        let source = Arc::new(fixtures::TransitiveFinding::default());
        let saved = getrlimit(Resource::Fsize);
        setrlimit(
            Resource::Fsize,
            Rlimit {
                current: Some(64),
                maximum: saved.maximum,
            },
        )
        .expect("restrict only disposable child plan writes");
        let result = install_reviewed(
            "fixture-tool@1.0.0",
            &stage,
            &owner.path().join("destination"),
            &owner.path().join("tools"),
            source.clone(),
            &crate::runtimes::security::RuntimeSecurity::fixture(),
        );
        setrlimit(Resource::Fsize, saved)
            .expect("restore child file-size budget before profile flush");
        let error = result
            .err()
            .context("Partial Cargo plan write was admitted")?;
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(nix::libc::EFBIG)
        );
        assert!(!data.join("phases").exists());
        assert!(source.seen.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn cargo_lock_cannot_substitute_a_remote_dependency_for_the_unpacked_root() {
        for source in [
            "registry+https://github.com/rust-lang/crates.io-index",
            "git+https://example.invalid/tool#abcd",
        ] {
            let lock = format!(
                "[[package]]\nname='tool'\nversion='1.0.0'\nsource='{source}'\nchecksum='{}'\n",
                "a".repeat(64)
            );
            let error = inventory(lock.as_bytes(), "tool", "1.0.0")
                .expect_err("the selected crate must be the unpacked local package");
            assert!(
                error.to_string().contains("selected local crate"),
                "{error}"
            );
        }
    }

    #[test]
    fn cargo_lock_binds_full_registry_coordinates_and_preserves_unknown_sources() -> Result<()> {
        let lock = format!(
            "[[package]]\nname='tool'\nversion='1.0.0'\n[[package]]\nname='dependency'\nversion='2.3.4'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n[[package]]\nname='private-dependency'\nversion='3.0.0'\nsource='git+https://example.invalid/project#abcd'\n",
            "a".repeat(64)
        );
        let (packages, checksums, gaps) = inventory(lock.as_bytes(), "tool", "1.0.0")?;
        assert_eq!(packages.len(), 3);
        assert_eq!(checksums.len(), 1);
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            packages
                .iter()
                .find(|package| package.name == "private-dependency")
                .unwrap()
                .origin,
            SecurityOrigin::Unknown
        );
        assert!(
            inventory(
                lock.replace("checksum=", "wrong=").as_bytes(),
                "tool",
                "1.0.0"
            )
            .is_err()
        );
        Ok(())
    }

    fn archive_fixture(directory: &Path) -> Result<(PathBuf, String)> {
        let writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut archive = tar::Builder::new(writer);
        for (name, bytes) in [
            (
                "Cargo.toml",
                b"[package]\nname='tool'\nversion='1.0.0'\n".as_slice(),
            ),
            ("src/main.rs", b"fn main() {}\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, format!("tool-1.0.0/{name}"), bytes)?;
        }
        let bytes = archive.into_inner()?.finish()?;
        let path = directory.join("tool-1.0.0.crate");
        fs::write(&path, &bytes)?;
        Ok((path, artifacts::hash(&bytes)))
    }

    #[test]
    fn cargo_cache_requires_one_matching_archive_and_authentic_extracted_source() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let cache = owner.path().join("cache");
        let index = cache.join("registry/cache/public");
        let source = cache.join("registry/src/public/tool-1.0.0");
        fs::create_dir_all(&index)?;
        fs::create_dir_all(source.parent().context("Missing source parent")?)?;
        fs::create_dir(cache.join("registry/src/unrelated-index"))?;
        let (archive, digest) = archive_fixture(owner.path())?;
        assert!(checked_cache_archive(&cache, "tool", "1.0.0", &digest).is_err());
        let cached = index.join("tool-1.0.0.crate");
        fs::copy(&archive, &cached)?;
        assert_eq!(
            checked_cache_archive(&cache, "tool", "1.0.0", &digest)?,
            cached
        );
        extract_verified_archive(&archive, &digest, &source, "tool-1.0.0", owner.path())?;
        fs::write(source.join(".cargo-ok"), b"local Cargo extraction marker")?;
        fs::write(source.join(".cargo-checksum.json"), b"{}")?;
        assert_eq!(
            verify_extracted_archive(&cache, &archive, &digest, "tool", "1.0.0", owner.path())?,
            source.join("Cargo.toml").canonicalize()?
        );
        fs::write(source.join("src/main.rs"), b"fn main() { panic!(); }\n")?;
        assert!(
            verify_extracted_archive(&cache, &archive, &digest, "tool", "1.0.0", owner.path())
                .is_err()
        );
        fs::write(&cached, b"changed downloaded bytes")?;
        assert!(checked_cache_archive(&cache, "tool", "1.0.0", &digest).is_err());
        fs::copy(&archive, &cached)?;
        let second = cache.join("registry/cache/other");
        fs::create_dir(&second)?;
        fs::copy(&archive, second.join("tool-1.0.0.crate"))?;
        assert!(checked_cache_archive(&cache, "tool", "1.0.0", &digest).is_err());
        Ok(())
    }

    #[test]
    fn cargo_rejects_corrupt_archives_wrong_roots_and_embedded_configuration() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let (archive, digest) = archive_fixture(owner.path())?;
        assert!(
            extract_verified_archive(
                &archive,
                &"0".repeat(64),
                &owner.path().join("hash"),
                "tool-1.0.0",
                owner.path()
            )
            .is_err()
        );
        assert!(
            extract_verified_archive(
                &archive,
                &digest,
                &owner.path().join("root"),
                "other-1.0.0",
                owner.path()
            )
            .is_err()
        );
        let broken = owner.path().join("broken.crate");
        fs::write(&broken, b"not gzip")?;
        assert!(
            extract_verified_archive(
                &broken,
                &artifacts::hash(b"not gzip"),
                &owner.path().join("gzip"),
                "tool-1.0.0",
                owner.path()
            )
            .is_err()
        );
        let project = owner.path().join("project");
        fs::create_dir_all(project.join("nested/.cargo"))?;
        fs::write(project.join("config.toml"), b"ordinary package data")?;
        reject_config(&project)?;
        for name in ["config", "config.toml"] {
            let path = project.join("nested/.cargo").join(name);
            fs::write(&path, b"[source.crates-io]\nreplace-with='private'\n")?;
            assert!(reject_config(&project).is_err());
            fs::remove_file(path)?;
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("config.toml", project.join("linked-source"))?;
            assert!(source_files(&project, false).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cargo_owner_binds_explicit_registry_coordinates_and_refuses_generated_lock_gaps()
    -> Result<()> {
        use crate::runtimes::tool_artifacts::tests as fixtures;
        const NAME: &str = "runtimes::cargo_tool::tests::cargo_owner_binds_explicit_registry_coordinates_and_refuses_generated_lock_gaps";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        crate::runtimes::common::detach_test_session();
        for (generated, redirected) in [(false, false), (true, false), (false, true)] {
            let script = fixtures::CARGO
                .replace("fetch) ;;", "fetch) mkdir -p \"$CARGO_HOME/git\"; printf 'controlled cache data' > \"$CARGO_HOME/git/fixture\" ;;")
                .replace("*) printf '{\"packages\":[", "*) cp \"$fixture/resolved.lock\" \"$(dirname \"$manifest\")/Cargo.lock\"; printf '{\"packages\":[");
            let script = if redirected {
                script.replace(
                    "%s/registry/src/public/fixture-dependency-2.3.4/Cargo.toml",
                    "%s/registry/src/public/fixture-tool-1.0.0/Cargo.toml",
                )
            } else {
                script
            };
            let (owner, data, stage) = fixtures::fixture("rust", "cargo", &script)?;
            let dependency = fixtures::crate_archive(
                &data,
                "fixture-dependency",
                "2.3.4",
                &[(
                    "Cargo.toml",
                    b"[package]\nname='fixture-dependency'\nversion='2.3.4'\n".to_vec(),
                )],
            )
            .expect("create controlled checksum-bound dependency archive");
            let lock = format!(
                "[[package]]\nname='fixture-tool'\nversion='1.0.0'\n[[package]]\nname='fixture-dependency'\nversion='2.3.4'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{dependency}'\n"
            );
            fs::write(data.join("resolved.lock"), &lock)?;
            let mut files = vec![
                (
                    "Cargo.toml",
                    b"[package]\nname='fixture-tool'\nversion='1.0.0'\n".to_vec(),
                ),
                ("src/main.rs", b"fn main() {}".to_vec()),
            ];
            if !generated {
                files.push(("Cargo.lock", lock.into_bytes()));
            }
            let digest = fixtures::crate_archive(&data, "fixture-tool", "1.0.0", &files)?;
            fs::write(
                data.join("seed.lock"),
                format!(
                    "[[package]]\nname='omg-admission-plan'\nversion='0.0.0'\ndependencies=['fixture-tool 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)']\n[[package]]\nname='fixture-tool'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{digest}'\n"
                ),
            ).expect("write explicit registry-coordinate seed lock");
            let destination = fixtures::previous(owner.path(), "cargo")?;
            let source = Arc::new(fixtures::TransitiveFinding {
                no_findings: true,
                ..Default::default()
            });
            let result = install_reviewed(
                "fixture-tool@1.0.0",
                &stage,
                &destination,
                &owner.path().join("tools"),
                source.clone(),
                &crate::runtimes::security::RuntimeSecurity::fixture(),
            );
            if redirected {
                let error = result.err().context("Accepted redirected Cargo source")?;
                assert!(error.to_string().contains("outside its verified crate"));
                assert!(!data.join("MATERIALIZED").exists());
                assert!(source.seen.lock().unwrap().is_empty());
                continue;
            }
            if generated {
                let error = result
                    .err()
                    .context("Generated lock gap bypassed unattended refusal")?;
                let error = format!("{error:#}");
                assert!(
                    error.contains("terminal") || error.contains("accept"),
                    "{error}"
                );
                assert!(!data.join("MATERIALIZED").exists());
            } else {
                let capability = result?;
                capability.verify(&stage)?;
                assert!(data.join("MATERIALIZED").is_dir());
                assert!(
                    !stage.join(".manager-home").exists(),
                    "cargo staging must remove .manager-home before sealing"
                );
                assert!(
                    !fs::read_dir(&stage)?
                        .filter_map(std::result::Result::ok)
                        .any(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .starts_with(".cargo-review-")
                        }),
                    "cargo staging must remove review workdir before sealing"
                );
            }
            let seen = source.seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            for (name, version) in [("fixture-tool", "1.0.0"), ("fixture-dependency", "2.3.4")] {
                assert!(
                    seen.iter().any(|package| {
                        package.origin == SecurityOrigin::CargoRegistry
                            && package.name == name
                            && package.version == version
                    }),
                    "missing crates.io assessment for {name}@{version}"
                );
            }
            assert_eq!(
                fs::read(destination.join("bin/fixture-tool"))?,
                b"previous reviewed tool"
            );
        }
        Ok(())
    }

    #[test]
    fn copy_verified_archive_streams_and_enforces_checksum_and_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("sample.crate");
        let payload = b"streamed cargo crate payload";
        fs::write(&source, payload)?;
        let digest = artifacts::hash(payload);

        let mut dest = tempfile::tempfile_in(dir.path())?;
        copy_verified_archive(&source, &digest, &mut dest, 1024)?;

        let mut bad_hash_dest = tempfile::tempfile_in(dir.path())?;
        let mismatch = copy_verified_archive(&source, &"0".repeat(64), &mut bad_hash_dest, 1024)
            .expect_err("wrong checksum must fail");
        assert!(
            mismatch
                .to_string()
                .contains("changed before source verification")
        );

        let mut oversize_dest = tempfile::tempfile_in(dir.path())?;
        let oversize = copy_verified_archive(&source, &digest, &mut oversize_dest, 4)
            .expect_err("oversize archive must fail");
        assert!(oversize.to_string().contains("bounded regular file"));
        Ok(())
    }

    #[test]
    fn reject_config_matches_case_insensitively_and_fails_closed_on_symlinks() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let project = owner.path().join("project");
        fs::create_dir_all(&project)?;
        fs::write(project.join("CONFIG.TOML"), b"ordinary package data")?;
        reject_config(&project)?;

        for (dir_name, file_name) in [
            (".CARGO", "CONFIG"),
            (".CARGO", "CONFIG.TOML"),
            (".Cargo", "Config.toml"),
            (".cargo", "CONFIG"),
        ] {
            let cargo_dir = project.join(dir_name);
            fs::create_dir_all(&cargo_dir)?;
            fs::write(
                cargo_dir.join(file_name),
                b"[source.crates-io]\nreplace-with='private'\n",
            )
            .expect("write cargo config");
            let err = reject_config(&project).expect_err("case-variant .cargo config must fail");
            assert!(
                err.to_string().contains("configuration-free"),
                "{dir_name}/{file_name}: {err:#}"
            );
            fs::remove_dir_all(&cargo_dir)?;
        }

        #[cfg(unix)]
        {
            let linked_file = project.join("linked-file");
            std::os::unix::fs::symlink(project.join("CONFIG.TOML"), &linked_file)?;
            let err = reject_config(&project).expect_err("symlinked file must fail closed");
            assert!(err.to_string().contains("symlink"), "{err:#}");
            fs::remove_file(&linked_file)?;

            let external_cfg = owner.path().join("external-cfg");
            fs::create_dir_all(&external_cfg)?;
            fs::write(external_cfg.join("config.toml"), b"[build]\n")?;
            let cargo_link = project.join(".cargo");
            std::os::unix::fs::symlink(&external_cfg, &cargo_link)?;
            let err = reject_config(&project).expect_err("symlinked .cargo dir must fail closed");
            assert!(err.to_string().contains("symlink"), "{err:#}");
            fs::remove_file(&cargo_link)?;

            let root_link = owner.path().join("project-link");
            std::os::unix::fs::symlink(&project, &root_link)?;
            let err = reject_config(&root_link).expect_err("symlinked root must fail closed");
            assert!(err.to_string().contains("symlink"), "{err:#}");
        }
        Ok(())
    }
}
