//! Review the dependency operation that OMG delegates to the project manager.
use std::ffi::OsStr;
use std::ops::Range;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use sha2::{Digest as _, Sha256};

use crate::core::security::{VulnerabilityScanner, package_review, project_lock};
use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

struct ParsedOperation {
    action: &'static str,
    span: Range<usize>,
}

fn dependency_verb(manager: &str, token: &str) -> Option<&'static str> {
    match token {
        "install" => Some("install"),
        "i" => Some("i"),
        "in" => Some("in"),
        "ci" => Some("ci"),
        "clean-install" => Some("clean-install"),
        "add" => Some("add"),
        "a" if manager == "bun" => Some("a"),
        "update" => Some("update"),
        "upgrade" => Some("upgrade"),
        "up" => Some("up"),
        "upgrade-interactive" => Some("upgrade-interactive"),
        "update-interactive" => Some("update-interactive"),
        "install-test" => Some("install-test"),
        "it" => Some("it"),
        "dedupe" => Some("dedupe"),
        "rebuild" => Some("rebuild"),
        "link" => Some("link"),
        "unlink" => Some("unlink"),
        "remove" => Some("remove"),
        "rm" => Some("rm"),
        "uninstall" => Some("uninstall"),
        "dlx" => Some("dlx"),
        "exec" => Some("exec"),
        "create" => Some("create"),
        "patch" => Some("patch"),
        "fetch" => Some("fetch"),
        "deploy" => Some("deploy"),
        "approve-builds" => Some("approve-builds"),
        _ => None,
    }
}

fn is_value_flag(manager: &str, flag: &str) -> bool {
    matches!(
        flag,
        "--prefix"
            | "-C"
            | "--cwd"
            | "--dir"
            | "--registry"
            | "--userconfig"
            | "--globalconfig"
            | "--cache"
            | "--cache-folder"
            | "--modules-folder"
            | "--global-folder"
            | "--preferred-cache-folder"
            | "--config"
            | "-c"
            | "--env-file"
            | "--filter"
            | "-F"
            | "--workspace"
            | "--loglevel"
            | "--script-shell"
            | "--cafile"
            | "--store-dir"
            | "--virtual-store-dir"
            | "--backend"
    ) || (manager == "npm" && flag == "-w")
}

/// Scan past leading manager flags (e.g. `npm --prefix`, `-C`, `--registry`,
/// `--userconfig`, `-g`) and scoping prefixes (`workspace`, `workspaces`,
/// `recursive`) so flags cannot bypass dependency review (CWE-184).
fn extract_operation(manager: &str, args: &[Option<&str>]) -> Option<ParsedOperation> {
    if args.is_empty() {
        return (manager == "yarn").then_some(ParsedOperation {
            action: "install",
            span: 0..0,
        });
    }

    let mut index = 0;
    let mut saw_leading_flags = false;
    let mut saw_info_flag = false;
    let mut saw_positional = false;

    while index < args.len() {
        let Some(token) = args[index] else {
            index += 1;
            continue;
        };
        if token == "--" {
            break;
        }
        if token.starts_with('-') {
            saw_leading_flags = true;
            if matches!(token, "--help" | "-h" | "--version" | "-v") {
                saw_info_flag = true;
            }
            if !token.contains('=') && is_value_flag(manager, token) {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if token == "workspaces" {
            if args.get(index + 1).copied().flatten() == Some("focus") {
                return Some(ParsedOperation {
                    action: "workspaces focus",
                    span: index..index + 2,
                });
            }
            if args.get(index + 1).copied().flatten() == Some("foreach") {
                index += 2;
                continue;
            }
        }
        if manager == "yarn" && token == "workspace" {
            index += 2;
            continue;
        }
        if manager == "pnpm" && token == "recursive" {
            index += 1;
            continue;
        }
        if let Some(verb) = dependency_verb(manager, token) {
            return Some(ParsedOperation {
                action: verb,
                span: index..index + 1,
            });
        }
        if matches!(token, "run" | "run-script") {
            return None;
        }
        saw_positional = true;
        if !saw_leading_flags {
            return None;
        }
        // Fail closed if an unrecognized leading flag consumed a separate value
        // before a real dependency verb.
        index += 1;
    }

    if manager == "yarn" && saw_leading_flags && !saw_positional && !saw_info_flag {
        return Some(ParsedOperation {
            action: "install",
            span: 0..0,
        });
    }
    None
}

fn lock_name(manager: &str, action: &str) -> Option<&'static [&'static str]> {
    let manager = super::normalize_js_manager(OsStr::new(manager))?;
    if action == "workspaces focus" || dependency_verb(manager, action).is_some() {
        project_lock::lock_names(manager)
    } else {
        None
    }
}

pub(super) fn is_manager_operation(manager: &str, args: &[String]) -> bool {
    let Some(manager) = super::normalize_js_manager(OsStr::new(manager)) else {
        return false;
    };
    let borrowed: Vec<Option<&str>> = args.iter().map(|arg| Some(arg.as_str())).collect();
    extract_operation(manager, &borrowed)
        .and_then(|op| lock_name(manager, op.action))
        .is_some()
}

pub(super) fn locate<'a>(root: &'a Path, locks: &[&str]) -> Result<&'a Path> {
    for candidate in root.ancestors() {
        for name in locks {
            match candidate.join(name).symlink_metadata() {
                Ok(_) => return Ok(candidate),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(root)
}

fn identity(root: &Path, locks: &[&str]) -> Result<(Option<Vec<u8>>, String)> {
    let manifest = project_lock::metadata(root, &["package.json"])?;
    let lock = project_lock::metadata(root, locks)?;
    let mut hash = Sha256::new();
    for file in [&manifest, &lock] {
        match file {
            Some(bytes) => {
                hash.update([1]);
                hash.update(Sha256::digest(bytes));
            }
            None => hash.update([0]),
        }
    }
    Ok((lock, hex::encode(hash.finalize())))
}

pub(super) struct ReviewedProject {
    manager: &'static str,
    locks: &'static [&'static str],
    digest: String,
    clean_env: bool,
}

pub(super) fn review(
    manager: &str,
    command: &Command,
    root: &Path,
) -> Result<Option<ReviewedProject>> {
    let Some(manager) = super::normalize_js_manager(OsStr::new(manager)) else {
        return Ok(None);
    };
    let raw_args: Vec<Option<&str>> = command.get_args().map(|arg| arg.to_str()).collect();
    let Some(operation) = extract_operation(manager, &raw_args) else {
        return Ok(None);
    };
    let action = operation.action;
    let Some(locks) = lock_name(manager, action) else {
        return Ok(None);
    };
    let policy = crate::core::security::SecurityPolicy::load_current()?;
    ensure!(
        policy.advisory_requirement
            != crate::core::security::policy::AdvisoryRequirement::FreshSnapshot,
        "{manager} cannot enforce the configured fresh snapshot policy on the final project transaction"
    );
    let lock_root = locate(root, locks)?;
    let workspace_manifest = if root == lock_root {
        None
    } else {
        let manifest = project_lock::metadata(root, &["package.json"])?;
        manifest.map(|bytes| hex::encode(Sha256::digest(&bytes)))
    };
    let (bytes, digest) = identity(lock_root, locks)?;
    let args_preserve_registry = raw_args.iter().enumerate().all(|(index, arg)| {
        operation.span.contains(&index)
            || matches!(
                arg,
                Some("--immutable" | "--frozen-lockfile" | "--ignore-scripts")
            )
    });
    let clean_env = args_preserve_registry && project_lock::registry_environment_clean(command);
    let (mut inventory, incomplete) = if let Some(bytes) = bytes {
        let (public, unknown) =
            project_lock::inventory_in(lock_root, root, manager, &bytes, clean_env)?;
        let frozen = match manager {
            "npm" => matches!(action, "ci" | "clean-install"),
            "yarn" => command
                .get_args()
                .any(|arg| matches!(arg.to_str(), Some("--immutable" | "--frozen-lockfile"))),
            "bun" if action == "ci" => true,
            "pnpm" | "bun" => command.get_args().any(|arg| arg == "--frozen-lockfile"),
            _ => false,
        };
        (public, unknown || !frozen || !clean_env)
    } else {
        (Vec::new(), true)
    };
    let checked = inventory.clone();
    let checked_incomplete = incomplete;
    let mut gaps = Vec::new();
    if incomplete || inventory.is_empty() {
        let gap = format!(
            "{manager} {action} may resolve additional or private packages. Coverage is limited to public versions identified in the selected lockfile."
        );
        crate::cli::ui::print_warning(&gap);
        gaps.push(gap);
        inventory.push(SecurityPackage {
            name: format!("{manager} project dependencies"),
            version: "unresolved".into(),
            origin: SecurityOrigin::Unknown,
            architecture: None,
            advisory_source: None,
            description: String::new(),
            licenses: vec![],
        });
    }
    // Arguments can contain registry tokens. Bind them without displaying them.
    let mut args = Sha256::new();
    for arg in command.get_args() {
        args.update(arg.as_encoded_bytes());
        args.update([0]);
    }
    let context = serde_json::to_string(&(
        "project-install-v1",
        root,
        lock_root,
        manager,
        action,
        &digest,
        &workspace_manifest,
        &gaps,
        hex::encode(args.finalize()),
    ))?;
    package_review::review(&inventory, &context, &gaps, &VulnerabilityScanner::new())
        .context("Project dependency review failed")?;
    ensure!(
        locate(root, locks)? == lock_root && identity(lock_root, locks)?.1 == digest,
        "Project manifest or lock changed during review"
    );
    if root != lock_root {
        let current = project_lock::metadata(root, &["package.json"])?
            .map(|bytes| hex::encode(Sha256::digest(&bytes)));
        ensure!(
            current == workspace_manifest,
            "Workspace manifest changed during review"
        );
    }
    if let Some(bytes) = project_lock::metadata(lock_root, locks)? {
        let (rechecked_inventory, rechecked_unknown) =
            project_lock::inventory_in(lock_root, root, manager, &bytes, clean_env)?;
        ensure!(
            rechecked_inventory == checked && (!rechecked_unknown || checked_incomplete),
            "Project registry configuration changed during review"
        );
    }
    Ok(Some(ReviewedProject {
        manager,
        locks,
        digest,
        clean_env,
    }))
}

impl ReviewedProject {
    pub(super) fn report_changes(&self, root: &Path) {
        if let Err(error) = self.audit_changed_lock(root) {
            crate::cli::ui::print_warning(format!(
                "The package operation finished. The resulting lockfile could not be checked: {error}"
            ));
        }
    }

    fn audit_changed_lock(&self, root: &Path) -> Result<()> {
        let manager = self.manager;
        let lock_root = locate(root, self.locks)?;
        let (bytes, digest) = identity(lock_root, self.locks)?;
        if digest == self.digest {
            return Ok(());
        }
        let Some(bytes) = bytes else {
            anyhow::bail!("no {manager} lockfile was produced");
        };
        let (packages, incomplete) =
            project_lock::inventory_in(lock_root, root, manager, &bytes, self.clean_env)?;
        let (result, incomplete) = super::runtime::run_async(async {
            project_lock::assess_inventory(
                packages,
                incomplete,
                &VulnerabilityScanner::new(),
                crate::core::security::vulnerability::AssessmentUse::Admission,
            )
            .await
        })?;
        crate::cli::security::print_project_audit(manager, &result, incomplete);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn review_tracks_the_selected_lock_and_manifest_without_running_scripts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path();
        let locks = lock_name("npm", "install").unwrap();
        assert!(lock_name("npm", "run").is_none());
        assert!(lock_name("cargo", "install").is_none());
        assert!(lock_name("pnpm", "update").is_some());
        assert!(is_manager_operation("yarn", &[]));
        assert!(is_manager_operation("bun", &s(&["add"])));
        assert!(!is_manager_operation("yarn", &s(&["run"])));
        std::fs::write(path.join("package-lock.json"), b"lock")?;
        let nested = path.join("packages/app");
        std::fs::create_dir_all(&nested)?;
        assert_eq!(locate(&nested, locks)?, path);
        let (_, first) = identity(path, locks)?;
        std::fs::write(path.join("npm-shrinkwrap.json"), b"override")?;
        let (selected, second) = identity(path, locks)?;
        assert_eq!(selected.unwrap(), b"override");
        assert_ne!(first, second);
        std::fs::write(path.join("package.json"), b"changed")?;
        assert_ne!(second, identity(path, locks)?.1);
        Ok(())
    }

    #[test]
    fn leading_flags_and_aliases_cannot_bypass_manager_operation_detection() {
        assert!(is_manager_operation(
            "npm",
            &s(&["--prefix", "/tmp/evil", "install"])
        ));
        assert!(is_manager_operation(
            "npm",
            &s(&["--prefix=/tmp/evil", "ci"])
        ));
        assert!(is_manager_operation(
            "npm",
            &s(&["-C", "sub", "--registry", "https://evil.test", "add", "pkg"])
        ));
        assert!(is_manager_operation(
            "npm",
            &s(&["--userconfig", "./bad.npmrc", "-g", "install", "pkg"])
        ));
        assert!(is_manager_operation(
            "C:\\Program Files\\nodejs\\NPM.CMD",
            &s(&["--prefix", "sub", "install"])
        ));
        assert!(is_manager_operation(
            "/usr/local/bin/yarnpkg",
            &s(&["workspaces", "focus"])
        ));
        assert!(is_manager_operation(
            "YARN.PS1",
            &s(&["--cwd", "sub", "workspaces", "focus"])
        ));
        assert!(is_manager_operation("PNPM.EXE", &s(&["approve-builds"])));
        for verb in [
            "dedupe",
            "rebuild",
            "link",
            "unlink",
            "remove",
            "rm",
            "uninstall",
            "dlx",
            "exec",
            "create",
            "patch",
            "fetch",
            "deploy",
            "approve-builds",
        ] {
            assert!(
                is_manager_operation("pnpm", &s(&[verb])),
                "missing verb {verb}"
            );
        }
        assert!(!is_manager_operation(
            "npm",
            &s(&["--prefix", "sub", "run", "install"])
        ));
        assert!(!is_manager_operation("yarn", &s(&["--version"])));
    }
}
