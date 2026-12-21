//! Resolve and review the locked graph before running package lifecycle scripts.
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use sha2::{Digest as _, Sha256};

use crate::core::security::{SecurityPolicy, VulnerabilityScanner, package_review, project_lock};

mod bun;
mod pnpm;
mod yarn;

/// Node.js v24 Permission Model flag: denies `child_process` spawning during
/// dependency resolution unless `--allow-child-process` is explicitly granted.
pub(super) const NODE_NO_SUBPROCESSES: &str = "--permission --allow-fs-read=* --allow-fs-write=*";

const SNAPSHOT_CONFIG_FILES: &[&str] = &[
    "package.json",
    "pnpm-workspace.yaml",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    ".pnpmfile.cjs",
    ".pnpmfile.mjs",
    ".env.yarn",
    ".env",
    ".env.local",
    ".env.production",
    ".env.production.local",
    ".env.development",
    ".env.development.local",
    ".env.test",
    ".env.test.local",
];

struct Plan {
    resolve: Option<Phase>,
    activate: Option<Phase>,
    /// Optional private staging directory kept alive through resolution and
    /// automatically deleted on drop so resolution never populates `node_modules`.
    staging: Option<tempfile::TempDir>,
}

#[derive(PartialEq, Eq)]
struct Phase {
    args: Vec<String>,
    env: Vec<(&'static str, &'static str)>,
}

pub(super) fn path_exists_no_follow(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn is_archive_name(value: &str) -> bool {
    let path = Path::new(value);
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tgz") || ext.eq_ignore_ascii_case("tar"))
        || path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
            && path
                .file_stem()
                .and_then(|stem| Path::new(stem).extension())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
}

/// Restrict CLI package selectors to canonical npm registry coordinates,
/// rejecting local/remote tarballs and non-registry protocols (CWE-184/494).
pub(super) fn is_registry_selector(selector: &str) -> bool {
    let scoped = selector.starts_with('@');
    let (name, version) = if let Some((name, version)) = selector.rsplit_once('@')
        && !name.is_empty()
    {
        (name, Some(version))
    } else {
        (selector, None)
    };
    let valid_part = |part: &str| {
        part.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
            })
    };
    let valid_name = if scoped {
        name.strip_prefix('@')
            .and_then(|name| name.split_once('/'))
            .is_some_and(|(scope, package)| valid_part(scope) && valid_part(package))
    } else {
        valid_part(name)
    };
    valid_name
        && !is_archive_name(name)
        && version.is_none_or(|version| {
            !version.is_empty()
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.+<>=~^*| ".contains(&byte))
        })
}

fn supported_manager(manager: &str) -> Option<&'static str> {
    match super::normalize_js_manager(OsStr::new(manager))? {
        manager @ ("pnpm" | "yarn" | "bun") => Some(manager),
        _ => None,
    }
}

pub(super) fn is_scoped_operation(manager: &str, args: &[String]) -> bool {
    let Some(manager) = supported_manager(manager) else {
        return false;
    };
    let Some(first) = args.first() else {
        return false;
    };
    (first.starts_with('-') || matches!(first.as_str(), "workspace" | "workspaces" | "recursive"))
        && (super::project_install::is_manager_operation(manager, args)
            || manager == "yarn"
                && first.starts_with('-')
                && !matches!(first.as_str(), "--help" | "-h" | "--version" | "-v"))
}

pub(super) fn requires_review(manager: &str, args: &[String]) -> bool {
    let Some(manager) = super::normalize_js_manager(OsStr::new(manager)) else {
        return false;
    };
    is_scoped_operation(manager, args)
        || super::project_install::is_manager_operation(manager, args)
}

const PHASE_SCRUB_ENV: &[&str] = &[
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_REPL_EXTERNAL_MODULE",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "OPENSSL_CONF",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BUN_OPTIONS",
    "BUN_BE_BUN",
    "COREPACK_HOME",
    "COREPACK_NPM_REGISTRY",
    "COREPACK_DEFAULT_TO_LATEST",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEMPLATE_DIR",
];

fn is_scrubbed_env_prefix(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.starts_with("git_config_") || lower.starts_with("yarn_")
}

fn build_phase_command(template: &Command, program: &Path, phase: &Phase, root: &Path) -> Command {
    let mut command = Command::new(program);
    command.current_dir(root).args(&phase.args);
    for (key, value) in template.get_envs() {
        if key.to_str().is_some_and(is_scrubbed_env_prefix) {
            command.env_remove(key);
            continue;
        }
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    for name in PHASE_SCRUB_ENV {
        command.env_remove(name);
    }
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(is_scrubbed_env_prefix) {
            command.env_remove(&name);
        }
    }
    command
        .env("COREPACK_ENABLE_NETWORK", "0")
        .env("COREPACK_ENABLE_AUTO_PIN", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .envs(phase.env.iter().copied());
    command
}

fn run_phase(template: &Command, program: &Path, phase: &Phase, root: &Path) -> Result<()> {
    let mut command = build_phase_command(template, program, phase, root);
    let status = command
        .status()
        .context("Cannot start the package manager")?;
    ensure!(status.success(), "Package manager exited with {status}");
    Ok(())
}

fn program_identity(program: &Path) -> Result<(PathBuf, sha2::digest::Output<Sha256>)> {
    let canonical = program.canonicalize()?;
    let mut file = std::fs::File::open(&canonical)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    Ok((canonical, hash.finalize()))
}

/// RAII rollback guard for root + workspace `package.json` and lockfiles.
/// Armed under the transaction lease so failed resolution, rejected review, or
/// failed pre-activation guards atomically restore original metadata (CWE-494).
struct MetadataBackup {
    entries: Vec<(PathBuf, Option<Vec<u8>>)>,
    armed: bool,
}

impl MetadataBackup {
    fn capture(root: &Path, locks: &[&str]) -> Result<Self> {
        let mut entries = Vec::new();
        entries.push((
            root.join("package.json"),
            project_lock::metadata(root, &["package.json"])?,
        ));
        for lock in locks {
            entries.push((root.join(lock), project_lock::metadata(root, &[lock])?));
        }
        for workspace_dir in workspace_manifests(root)? {
            entries.push((
                workspace_dir.join("package.json"),
                project_lock::metadata(&workspace_dir, &["package.json"])?,
            ));
        }
        Ok(Self {
            entries,
            armed: true,
        })
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
        let parent = path
            .parent()
            .context("Metadata backup path has no parent directory")?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(bytes)?;
        temp.as_file().sync_all()?;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            std::fs::remove_file(path)?;
        }
        temp.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    fn restore_best_effort(&self) {
        for (path, original) in &self.entries {
            let outcome = match original {
                Some(bytes) => Self::atomic_write(path, bytes),
                None => match std::fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.into()),
                },
            };
            if let Err(error) = outcome {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "Failed to restore project metadata after aborted dependency review"
                );
            }
        }
    }
}

impl Drop for MetadataBackup {
    fn drop(&mut self) {
        if self.armed {
            self.restore_best_effort();
        }
    }
}

fn run_plan(
    plan: &Plan,
    mut backup: Option<MetadataBackup>,
    mut verify_phase: impl FnMut(&Phase, Option<&str>) -> Result<()>,
    mut run: impl FnMut(&Phase) -> Result<()>,
    review: impl FnOnce() -> Result<String>,
) -> Result<()> {
    if let Some(phase) = &plan.resolve {
        verify_phase(phase, None)?;
        run(phase).context("Script-free dependency resolution failed")?;
    }
    let approved = review().context(
        "Resolved dependency review failed before installation; project metadata was restored",
    )?;
    if let Some(phase) = &plan.activate {
        verify_phase(phase, Some(&approved))?;
        if let Some(backup) = backup.as_mut() {
            backup.disarm();
        }
        run(phase).context("Frozen installation failed")?;
    } else if let Some(backup) = backup.as_mut() {
        backup.disarm();
    }
    // Keep any private resolution staging directory alive until the plan finishes.
    let _ = &plan.staging;
    Ok(())
}

pub(super) fn execute(
    manager: &str,
    command: &Command,
    working_dir: &Path,
    verify_runtime: impl Fn() -> Result<()>,
) -> Result<bool> {
    let Some(manager) = supported_manager(manager) else {
        return Ok(false);
    };
    let args = command
        .get_args()
        .map(|arg| {
            arg.to_str()
                .context("Package manager argument is not UTF-8")
                .map(str::to_owned)
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !is_scoped_operation(manager, &args),
        "Put the package operation before its options so OMG can review the intended graph"
    );
    if !super::project_install::is_manager_operation(manager, &args) {
        return Ok(false);
    }
    let policy = SecurityPolicy::load_current()?;
    ensure!(
        policy.advisory_requirement
            != crate::core::security::policy::AdvisoryRequirement::FreshSnapshot,
        "{manager} cannot enforce the configured native snapshot policy"
    );
    let locks = project_lock::lock_names(manager).context("Missing lockfile mapping")?;
    let root = super::project_install::locate(working_dir, locks)?;
    ensure!(
        root == working_dir,
        "Run the reviewed package operation from the workspace lockfile directory"
    );
    for parent in root.ancestors().skip(1) {
        let workspace = project_lock::metadata(parent, &["package.json"])?
            .map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes))
            .transpose()?
            .is_some_and(|manifest| manifest.get("workspaces").is_some());
        ensure!(
            !workspace && !path_exists_no_follow(&parent.join("pnpm-workspace.yaml"))?,
            "Run the reviewed package operation from the enclosing workspace root"
        );
    }
    let canonical_root = root.canonicalize()?;
    let lease_directory = crate::core::paths::cache_dir().join("project-transactions");
    std::fs::create_dir_all(&lease_directory)?;
    let lease_name = hex::encode(Sha256::digest(
        canonical_root.as_os_str().as_encoded_bytes(),
    ));
    let _lease = crate::runtimes::common::try_lock_runtime_file(&lease_directory, &lease_name)?;
    let environment = super::command_environment(command)?;
    let program = super::runtime::resolve_program_from_path(
        command.get_program(),
        environment.get("PATH").map(String::as_str),
    )
    .context("Cannot locate the package manager")?;
    let executable = program_identity(&program)?;
    ensure!(
        !executable.0.starts_with(&canonical_root),
        "Refusing to execute a package manager binary located inside the project directory"
    );
    let plan_for = || match manager {
        "pnpm" => pnpm::plan(&args, root),
        "yarn" => yarn::plan(&args, root),
        "bun" => bun::plan(&args, root),
        _ => unreachable!(),
    };
    let plan = plan_for()?;
    let clean_env = project_lock::registry_environment_clean(command);
    ensure!(
        clean_env,
        "A reviewed dependency operation cannot use environment overrides for its registry or configuration directory"
    );
    let backup = MetadataBackup::capture(root, locks)?;
    run_plan(
        &plan,
        Some(backup),
        |phase, digest| {
            verify_runtime()?;
            ensure!(
                SecurityPolicy::load_current()? == policy,
                "Security policy changed during dependency review"
            );
            ensure!(
                program_identity(&program)? == executable,
                "Package manager changed during dependency review"
            );
            if let Some(digest) = digest {
                ensure!(
                    snapshot(root, locks)?.1 == digest,
                    "Project inputs changed after dependency review"
                );
                let current = plan_for()?;
                ensure!(
                    current.activate.as_ref() == Some(phase),
                    "Package manager configuration changed during review"
                );
            }
            validate_manifests(root, manager)
        },
        |phase| run_phase(command, &program, phase, root),
        || {
            let (lock, digest) = snapshot(root, locks)?;
            let (inventory, incomplete) = project_lock::inventory(root, manager, &lock, clean_env)?;
            ensure!(
                !incomplete,
                "The lockfile contains dependencies whose exact public versions could not be established"
            );
            if !inventory.is_empty() {
                let context = serde_json::to_string(&(
                    "resolved-project-dependencies",
                    root,
                    manager,
                    &digest,
                ))?;
                let review = package_review::review(
                    &inventory,
                    &context,
                    &[],
                    &VulnerabilityScanner::new(),
                )?;
                ensure!(
                    review
                        .assessments()
                        .iter()
                        .all(|item| item.coverage.provenance().is_some()),
                    "OMG-CVE did not return advisory evidence for every locked version"
                );
            }
            Ok(digest)
        },
    )?;
    Ok(true)
}

fn validate_manifests(root: &Path, manager: &str) -> Result<()> {
    let (local_workspaces, incomplete) =
        project_lock::discover_local_workspaces_checked(root, Some(manager));
    ensure!(
        !incomplete,
        "Workspace configuration could not be completely verified"
    );
    let workspace_names: std::collections::BTreeSet<&str> =
        local_workspaces.values().map(String::as_str).collect();
    let mut directories = workspace_manifests(root)?;
    directories.push(root.to_path_buf());
    for directory in directories {
        let Some(bytes) = project_lock::metadata(&directory, &["package.json"])? else {
            continue;
        };
        let document: serde_json::Value = serde_json::from_slice(&bytes)
            .context("Invalid package.json in dependency transaction")?;
        for key in [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
            "overrides",
            "resolutions",
        ] {
            let allow_workspace = !matches!(key, "overrides" | "resolutions");
            if let Some(values) = document.get(key) {
                ensure!(
                    registry_requirements(values, &workspace_names, allow_workspace),
                    "The package manifest contains a dependency specifier that cannot be resolved in the reviewed registry workflow"
                );
            }
        }
        if let Some(patched) = document.get("patchedDependencies") {
            ensure!(
                patched.as_object().is_some_and(serde_json::Map::is_empty),
                "The package manifest contains patchedDependencies, which cannot be used in the reviewed registry workflow"
            );
        }
        if let Some(pnpm) = document.get("pnpm") {
            let pnpm = pnpm
                .as_object()
                .context("The package manifest contains a malformed pnpm configuration")?;
            if let Some(patched) = pnpm.get("patchedDependencies") {
                ensure!(
                    patched.as_object().is_some_and(serde_json::Map::is_empty),
                    "The package manifest contains pnpm.patchedDependencies, which cannot be used in the reviewed registry workflow"
                );
            }
            if let Some(hooks) = pnpm.get("hooks") {
                ensure!(
                    hooks.as_object().is_some_and(serde_json::Map::is_empty),
                    "The package manifest contains pnpm.hooks, which cannot be used in the reviewed registry workflow"
                );
            }
            if let Some(overrides) = pnpm.get("overrides") {
                ensure!(
                    registry_requirements(overrides, &workspace_names, false),
                    "The package manifest contains a pnpm.overrides specifier that cannot be resolved in the reviewed registry workflow"
                );
            }
            if let Some(extensions) = pnpm.get("packageExtensions") {
                let extensions = extensions
                    .as_object()
                    .context("The package manifest contains malformed pnpm.packageExtensions")?;
                for extension in extensions.values() {
                    let extension = extension.as_object().context(
                        "The package manifest contains a malformed pnpm.packageExtensions entry",
                    )?;
                    for (field, values) in extension {
                        match field.as_str() {
                            "dependencies" | "optionalDependencies" | "peerDependencies" => {
                                ensure!(
                                    registry_requirements(values, &workspace_names, false),
                                    "The package manifest contains a pnpm.packageExtensions specifier that cannot be resolved in the reviewed registry workflow"
                                );
                            }
                            "peerDependenciesMeta" => {
                                ensure!(
                                    values.is_object(),
                                    "The package manifest contains malformed pnpm.packageExtensions.peerDependenciesMeta"
                                );
                            }
                            _ => anyhow::bail!(
                                "The package manifest contains an unsupported pnpm.packageExtensions field '{field}'"
                            ),
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn registry_requirements(
    value: &serde_json::Value,
    workspace_names: &std::collections::BTreeSet<&str>,
    allow_workspace: bool,
) -> bool {
    match value {
        serde_json::Value::Object(entries) => entries.iter().all(|(dep_name, dep_spec)| {
            if allow_workspace
                && let Some(specifier) = dep_spec.as_str()
                && let Some(ws_range) = specifier.strip_prefix("workspace:")
            {
                return workspace_names.contains(dep_name.as_str())
                    && (matches!(ws_range, "*" | "^" | "~")
                        || (!ws_range.is_empty()
                            && !ws_range.bytes().all(|byte| byte == b'.')
                            && ws_range.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || b"._-+<>=~^*| ".contains(&byte)
                            })));
            }
            registry_requirements(dep_spec, workspace_names, false)
        }),
        serde_json::Value::String(specifier) => {
            if let Some(alias) = specifier.strip_prefix("npm:") {
                return alias.rsplit_once('@').is_some_and(|(name, version)| {
                    crate::core::security::npm::registry_name(name)
                        && !version.starts_with("npm:")
                        && registry_requirements(
                            &serde_json::Value::String(version.to_owned()),
                            workspace_names,
                            false,
                        )
                });
            }
            !specifier.is_empty()
                && specifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-+<>=~^*| ".contains(&byte))
                && !is_archive_name(specifier)
        }
        _ => false,
    }
}

fn hash_length_prefixed(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

fn hash_config_files(hash: &mut Sha256, directory: &Path) -> Result<()> {
    for name in SNAPSHOT_CONFIG_FILES {
        hash_length_prefixed(hash, name.as_bytes());
        match project_lock::metadata(directory, &[name])? {
            Some(bytes) => {
                hash.update([1]);
                hash.update((bytes.len() as u64).to_le_bytes());
                hash.update(Sha256::digest(&bytes));
            }
            None => hash.update([0]),
        }
    }
    Ok(())
}

fn snapshot(root: &Path, locks: &[&str]) -> Result<(Vec<u8>, String)> {
    let lock = project_lock::metadata(root, locks)?
        .context("The package manager produced no supported lockfile")?;
    let mut hash = Sha256::new();
    hash.update(b"omg-project-snapshot-v2\0");
    hash.update(b"lock\0");
    hash.update((lock.len() as u64).to_le_bytes());
    hash.update(Sha256::digest(&lock));
    for directory in root.ancestors() {
        hash.update(b"ancestor\0");
        hash_length_prefixed(&mut hash, directory.as_os_str().as_encoded_bytes());
        hash_config_files(&mut hash, directory)?;
    }
    for path in workspace_manifests(root)? {
        hash.update(b"workspace\0");
        hash_length_prefixed(&mut hash, path.as_os_str().as_encoded_bytes());
        hash_config_files(&mut hash, &path)?;
    }
    hash.update(b"end\0");
    Ok((lock, hex::encode(hash.finalize())))
}

fn workspace_manifests(root: &Path) -> Result<Vec<PathBuf>> {
    let has_workspaces = project_lock::metadata(root, &["package.json"])?
        .map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes))
        .transpose()?
        .is_some_and(|manifest| manifest.get("workspaces").is_some());
    if !has_workspaces && !path_exists_no_follow(&root.join("pnpm-workspace.yaml"))? {
        return Ok(Vec::new());
    }
    let mut pending = vec![root.to_path_buf()];
    let mut parents = Vec::new();
    let mut scanned = 0;
    while let Some(path) = pending.pop() {
        if path != root {
            let manifest = path.join("package.json");
            match std::fs::symlink_metadata(&manifest) {
                Ok(meta) => {
                    ensure!(
                        meta.is_file(),
                        "Workspace manifest {} must be a regular file",
                        manifest.display()
                    );
                    parents.push(path.clone());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            scanned += 1;
            ensure!(
                scanned <= 100_000,
                "Project tree exceeds the dependency review limit"
            );
            if entry.file_type()?.is_dir()
                && entry.file_name().to_str().is_some_and(|name| {
                    !name.starts_with('.') && !matches!(name, "node_modules" | "target")
                })
            {
                pending.push(entry.path());
            }
        }
    }
    parents.sort_unstable();
    Ok(parents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_after_resolution_keeps_activation_from_running() -> Result<()> {
        let phase = |name: &str| Phase {
            args: vec![name.to_owned()],
            env: vec![],
        };
        let plan = Plan {
            resolve: Some(phase("resolve")),
            activate: Some(phase("activate")),
            staging: None,
        };
        let mut invoked = Vec::new();
        let result = run_plan(
            &plan,
            None,
            |_, _| Ok(()),
            |phase| {
                invoked.push(phase.args[0].clone());
                Ok(())
            },
            || anyhow::bail!("rejected dependency"),
        );
        assert!(result.is_err());
        assert_eq!(invoked, ["resolve"]);
        invoked.clear();
        run_plan(
            &plan,
            None,
            |phase, approval| {
                assert_eq!(approval.is_some(), phase.args[0] == "activate");
                Ok(())
            },
            |phase| {
                invoked.push(phase.args[0].clone());
                Ok(())
            },
            || Ok("approved".into()),
        )?;
        assert_eq!(invoked, ["resolve", "activate"]);
        Ok(())
    }

    #[test]
    fn metadata_backup_rolls_back_on_resolve_review_or_pre_activate_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/app"))?;
        let orig_root_pkg = br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#;
        let orig_ws_pkg = br#"{"name":"@repo/app","version":"1.0.0"}"#;
        let orig_lock = b"original-lock";
        std::fs::write(root.join("package.json"), orig_root_pkg)?;
        std::fs::write(root.join("packages/app/package.json"), orig_ws_pkg)?;
        std::fs::write(root.join("bun.lockb"), orig_lock)?;

        let phase = |name: &str| Phase {
            args: vec![name.to_owned()],
            env: vec![],
        };
        let plan = Plan {
            resolve: Some(phase("resolve")),
            activate: Some(phase("activate")),
            staging: None,
        };
        let locks = &["bun.lock", "bun.lockb"];

        // 1. Failure in review() restores root + workspace manifests and removes newly created lockfile.
        let backup = MetadataBackup::capture(root, locks)?;
        let res = run_plan(
            &plan,
            Some(backup),
            |_, _| Ok(()),
            |_| {
                std::fs::write(root.join("package.json"), b"poisoned-root")?;
                std::fs::write(root.join("packages/app/package.json"), b"poisoned-ws")?;
                std::fs::write(root.join("bun.lock"), b"poisoned-new-lock")?;
                std::fs::write(root.join("bun.lockb"), b"poisoned-old-lock")?;
                Ok(())
            },
            || anyhow::bail!("CVE rejected"),
        );
        assert!(res.is_err());
        assert_eq!(std::fs::read(root.join("package.json"))?, orig_root_pkg);
        assert_eq!(
            std::fs::read(root.join("packages/app/package.json"))?,
            orig_ws_pkg
        );
        assert_eq!(std::fs::read(root.join("bun.lockb"))?, orig_lock);
        assert!(!root.join("bun.lock").exists());

        // 2. Failure in pre-activate guard restores mutated metadata.
        let backup = MetadataBackup::capture(root, locks)?;
        let res = run_plan(
            &plan,
            Some(backup),
            |_, approval| {
                if approval.is_some() {
                    anyhow::bail!("policy changed before activate");
                }
                Ok(())
            },
            |_| {
                std::fs::write(root.join("package.json"), b"poisoned-root")?;
                std::fs::write(root.join("bun.lock"), b"poisoned-new-lock")?;
                Ok(())
            },
            || Ok("approved".into()),
        );
        assert!(res.is_err());
        assert_eq!(std::fs::read(root.join("package.json"))?, orig_root_pkg);
        assert!(!root.join("bun.lock").exists());

        // 3. Successful pre-activate disarms backup and preserves approved metadata.
        let backup = MetadataBackup::capture(root, locks)?;
        run_plan(
            &plan,
            Some(backup),
            |_, _| Ok(()),
            |p| {
                if p.args[0] == "resolve" {
                    std::fs::write(root.join("bun.lock"), b"approved-lock")?;
                }
                Ok(())
            },
            || Ok("approved".into()),
        )?;
        assert_eq!(std::fs::read(root.join("bun.lock"))?, b"approved-lock");
        Ok(())
    }

    #[test]
    fn requires_review_includes_npm_leading_flags_and_normalized_aliases() {
        let s = |args: &[&str]| args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        assert!(requires_review(
            "npm",
            &s(&["--prefix", "/tmp/evil", "install"])
        ));
        assert!(requires_review(
            "NPM.CMD",
            &s(&["--registry", "https://evil.test", "ci"])
        ));
        assert!(requires_review(
            "/usr/bin/yarnpkg",
            &s(&["workspaces", "focus"])
        ));
        assert!(requires_review(
            "C:\\tools\\PNPM.EXE",
            &s(&["--dir", "sub", "add", "lodash"])
        ));
        assert!(!requires_review(
            "npm",
            &s(&["--prefix", "sub", "run", "build"])
        ));
    }

    #[test]
    fn manifest_validation_admits_verified_local_workspace_deps_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/app"))?;
        std::fs::create_dir_all(root.join("packages/shared"))?;
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )?;
        std::fs::write(
            root.join("packages/shared/package.json"),
            br#"{"name":"@repo/shared","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}"#,
        )?;
        std::fs::write(
            root.join("packages/app/package.json"),
            br#"{"name":"@repo/app","version":"1.0.0","dependencies":{"@repo/shared":"workspace:*"}}"#,
        )?;
        validate_manifests(root, "yarn")?;

        // Unknown workspace package name must still fail closed.
        std::fs::write(
            root.join("packages/app/package.json"),
            br#"{"name":"@repo/app","version":"1.0.0","dependencies":{"ghost":"workspace:*"}}"#,
        )?;
        assert!(validate_manifests(root, "yarn").is_err());

        // Path-like workspace specifiers must still fail closed.
        std::fs::write(
            root.join("packages/app/package.json"),
            br#"{"name":"@repo/app","version":"1.0.0","dependencies":{"@repo/shared":"workspace:../shared"}}"#,
        )?;
        assert!(validate_manifests(root, "yarn").is_err());
        Ok(())
    }

    #[test]
    fn manifest_validation_checks_pnpm_fields_patched_deps_and_archive_extensions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();

        // Valid pnpm.overrides and pnpm.packageExtensions are accepted.
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"root","pnpm":{"overrides":{"lodash":"^4.17.21"},"packageExtensions":{"foo":{"dependencies":{"bar":"^1.0.0"},"peerDependenciesMeta":{"baz":{"optional":true}}}}}}"#,
        )?;
        validate_manifests(root, "pnpm")?;

        // Empty patchedDependencies and pnpm.hooks are accepted.
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"root","patchedDependencies":{},"pnpm":{"patchedDependencies":{},"hooks":{}}}"#,
        )?;
        validate_manifests(root, "pnpm")?;

        // Non-empty top-level patchedDependencies, pnpm.patchedDependencies, pnpm.hooks,
        // malformed pnpm/packageExtensions, non-registry overrides, and .tar/.tar.gz/.tgz
        // specifiers must all fail closed.
        for bad in [
            r#"{"name":"root","patchedDependencies":{"lodash@4.17.21":"patches/lodash.patch"}}"#,
            r#"{"name":"root","pnpm":"invalid"}"#,
            r#"{"name":"root","pnpm":{"patchedDependencies":{"lodash@4.17.21":"patches/lodash.patch"}}}"#,
            r#"{"name":"root","pnpm":{"hooks":{"readPackage":"evil.cjs"}}}"#,
            r#"{"name":"root","pnpm":{"overrides":{"lodash":"https://evil.test/pkg.tgz"}}}"#,
            r#"{"name":"root","pnpm":{"overrides":{"lodash":"workspace:*"}}}"#,
            r#"{"name":"root","pnpm":{"packageExtensions":"bad"}}"#,
            r#"{"name":"root","pnpm":{"packageExtensions":{"foo":"bad"}}}"#,
            r#"{"name":"root","pnpm":{"packageExtensions":{"foo":{"dependencies":{"bar":"file:../evil"}}}}}"#,
            r#"{"name":"root","pnpm":{"packageExtensions":{"foo":{"unknownField":{}}}}}"#,
            r#"{"name":"root","dependencies":{"a":"evil.tgz"}}"#,
            r#"{"name":"root","dependencies":{"a":"evil.tar"}}"#,
            r#"{"name":"root","dependencies":{"a":"evil.tar.gz"}}"#,
        ] {
            std::fs::write(root.join("package.json"), bad.as_bytes())?;
            assert!(
                validate_manifests(root, "pnpm").is_err(),
                "expected manifest rejection for: {bad}"
            );
        }
        assert!(!is_registry_selector("evil.tgz"));
        assert!(!is_registry_selector("evil.tar"));
        assert!(!is_registry_selector("evil.tar.gz"));
        Ok(())
    }

    #[test]
    fn phase_command_scrubs_all_yarn_env_vars_before_applying_safe_env() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut template = Command::new("yarn");
        template
            .env("YARN_ENABLE_STRICT_SSL", "0")
            .env("yarn_ca_file_path", "/tmp/evil.pem")
            .env("YARN_UNSAFE_HTTP_WHITELIST", "evil.test")
            .env("KEEP_ME", "1");
        let phase = Phase {
            args: vec!["install".into()],
            env: vec![("YARN_CHECKSUM_BEHAVIOR", "throw")],
        };
        let cmd = build_phase_command(&template, Path::new("/usr/bin/yarn"), &phase, dir.path());
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_str()?.to_owned(),
                    v.and_then(|val| val.to_str()).map(str::to_owned),
                ))
            })
            .collect();
        assert_eq!(envs.get("YARN_ENABLE_STRICT_SSL"), Some(&None));
        assert_eq!(envs.get("yarn_ca_file_path"), Some(&None));
        assert_eq!(envs.get("YARN_UNSAFE_HTTP_WHITELIST"), Some(&None));
        assert_eq!(
            envs.get("YARN_CHECKSUM_BEHAVIOR"),
            Some(&Some("throw".to_owned()))
        );
        assert_eq!(envs.get("KEEP_ME"), Some(&Some("1".to_owned())));
        Ok(())
    }
}
