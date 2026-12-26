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
    let policy = crate::core::security::SecurityPolicy::load_current()?;
    review_with_source(
        manager,
        command,
        root,
        &policy,
        &VulnerabilityScanner::new(),
    )
}

fn review_with_source(
    manager: &str,
    command: &Command,
    root: &Path,
    policy: &crate::core::security::SecurityPolicy,
    scanner: &dyn crate::core::security::vulnerability::VulnerabilitySource,
) -> Result<Option<ReviewedProject>> {
    let Some(manager) = super::normalize_js_manager(OsStr::new(manager)) else {
        return Ok(None);
    };
    let raw_args: Vec<Option<&str>> = command.get_args().map(|arg| arg.to_str()).collect();
    let Some(operation) = extract_operation(manager, &raw_args) else {
        return Ok(None);
    };
    let action = operation.action;
    let locks = project_lock::lock_names(manager).context("Missing lockfile mapping")?;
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
            _ => command.get_args().any(|arg| arg == "--frozen-lockfile"),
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
    package_review::review(&inventory, &context, &gaps, scanner)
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
    let recheck = LockRecheck {
        lock_root,
        root,
        manager,
        locks,
        clean_env,
        checked: &checked,
        checked_incomplete,
    };
    recheck_lock_inventory(&recheck)?;
    Ok(Some(ReviewedProject {
        manager,
        locks,
        digest,
        clean_env,
    }))
}

struct LockRecheck<'a> {
    lock_root: &'a Path,
    root: &'a Path,
    manager: &'a str,
    locks: &'a [&'a str],
    clean_env: bool,
    checked: &'a [SecurityPackage],
    checked_incomplete: bool,
}

fn recheck_lock_inventory(recheck: &LockRecheck<'_>) -> Result<()> {
    if let Some(bytes) = project_lock::metadata(recheck.lock_root, recheck.locks)? {
        let (rechecked_inventory, rechecked_unknown) = project_lock::inventory_in(
            recheck.lock_root,
            recheck.root,
            recheck.manager,
            &bytes,
            recheck.clean_env,
        )?;
        ensure!(
            rechecked_inventory == recheck.checked
                && (!rechecked_unknown || recheck.checked_incomplete),
            "Project registry configuration changed during review"
        );
    }
    Ok(())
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
pub(super) struct CleanVulnerabilitySource;

#[cfg(test)]
impl crate::core::security::vulnerability::VulnerabilitySource for CleanVulnerabilitySource {
    fn assess_packages<'a>(
        &'a self,
        inventory: &'a [SecurityPackage],
        _evidence_use: crate::core::security::vulnerability::AssessmentUse,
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
            Ok(inventory
                .iter()
                .cloned()
                .map(
                    |package| crate::core::security::vulnerability::PackageAssessment {
                        package,
                        coverage: crate::core::security::vulnerability::PackageCoverage::Assessed {
                            provenance: crate::core::security::scan::AdvisoryProvenance::Osv {
                                ecosystem: "npm".into(),
                            },
                        },
                        findings: Vec::new(),
                    },
                )
                .collect())
        })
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
        assert!(!is_manager_operation("yarn", &s(&["workspaces", "list"])));

        let empty = tempfile::tempdir().expect("empty dir");
        recheck_lock_inventory(&LockRecheck {
            lock_root: empty.path(),
            root: empty.path(),
            manager: "npm",
            locks: &["package-lock.json"],
            clean_env: true,
            checked: &[],
            checked_incomplete: false,
        })
        .expect("absent lockfile recheck succeeds");
        use std::fmt::Write as _;
        let mut huge_lock = String::from("{\"lockfileVersion\":3,\"packages\":{\"\":{}");
        let sha512 = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        for idx in 0..4096 {
            let _ = write!(
                huge_lock,
                ",\"node_modules/p{idx}\":{{\"version\":\"1.0.0\",\"resolved\":\"https://registry.npmjs.org/p{idx}/-/p{idx}-1.0.0.tgz\",\"integrity\":\"{sha512}\"}}"
            );
        }
        huge_lock.push_str("}}");
        std::fs::write(empty.path().join("package-lock.json"), huge_lock)
            .expect("write oversized lockfile");
        let recheck_err = recheck_lock_inventory(&LockRecheck {
            lock_root: empty.path(),
            root: empty.path(),
            manager: "npm",
            locks: &["package-lock.json"],
            clean_env: true,
            checked: &[],
            checked_incomplete: false,
        })
        .expect_err("oversized lockfile must fail inventory_in");
        assert!(recheck_err.to_string().contains("dependency review limit"));
    }

    #[test]
    fn extract_operation_covers_scoping_delimiters_and_fallback_branches() {
        assert!(extract_operation("npm", &[None, Some("install")]).is_some());
        assert!(extract_operation("npm", &[Some("--"), Some("install")]).is_none());
        assert!(
            extract_operation(
                "yarn",
                &[Some("workspaces"), Some("foreach"), Some("install")]
            )
            .is_some()
        );
        assert!(
            extract_operation("yarn", &[Some("workspace"), Some("app"), Some("add")]).is_some()
        );
        assert!(extract_operation("pnpm", &[Some("recursive"), Some("install")]).is_some());
        assert!(extract_operation("npm", &[Some("test")]).is_none());
        assert!(
            extract_operation("npm", &[Some("--unknown"), Some("val"), Some("install")]).is_some()
        );
        assert!(extract_operation("yarn", &[Some("--frozen-lockfile")]).is_some());
        assert!(extract_operation("bun", &[Some("a"), Some("pkg")]).is_some());
    }

    #[test]
    fn locate_falls_back_to_root_and_propagates_non_not_found_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let found = locate(dir.path(), &["definitely-missing-lockfile.lock"]).expect("locate");
        assert_eq!(found, dir.path());

        #[cfg(unix)]
        {
            let file_path = dir.path().join("not-a-dir");
            std::fs::write(&file_path, b"x").expect("write file");
            assert!(locate(&file_path, &["package-lock.json"]).is_err());
        }
    }

    #[test]
    #[serial_test::serial]
    fn review_covers_clean_root_workspace_managers_incomplete_and_policy_gates() {
        let root_dir = tempfile::tempdir().expect("tempdir");
        let root = root_dir.path();

        let npm_lock = br#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root"},
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
                }
            }
        }"#;
        std::fs::write(root.join("package.json"), br#"{"name":"root"}"#).expect("package.json");
        std::fs::write(root.join("package-lock.json"), npm_lock).expect("package-lock.json");

        let workspace = root.join("packages/app");
        std::fs::create_dir_all(&workspace).expect("workspace dir");
        std::fs::write(workspace.join("package.json"), br#"{"name":"app"}"#).expect("ws pkg");

        let default_policy = crate::core::security::SecurityPolicy::default();
        let fresh_policy = crate::core::security::SecurityPolicy {
            advisory_requirement: crate::core::security::policy::AdvisoryRequirement::FreshSnapshot,
            ..crate::core::security::SecurityPolicy::default()
        };

        let mut non_js = Command::new("cargo");
        non_js.arg("build");
        assert!(review("cargo", &non_js, root).expect("cargo").is_none());

        let mut npm_ci = Command::new("npm");
        npm_ci.arg("ci");
        for (key, _) in std::env::vars_os() {
            npm_ci.env_remove(&key);
        }
        let reviewed = review_with_source(
            "npm",
            &npm_ci,
            root,
            &default_policy,
            &CleanVulnerabilitySource,
        )
        .expect("clean npm ci review")
        .expect("reviewed project");
        // Unchanged lockfile returns immediately.
        reviewed.report_changes(root);

        // Workspace review exercises root != lock_root manifest binding.
        let ws_reviewed = review_with_source(
            "npm",
            &npm_ci,
            &workspace,
            &default_policy,
            &CleanVulnerabilitySource,
        )
        .expect("clean workspace npm ci review")
        .expect("ws reviewed");
        assert_eq!(ws_reviewed.manager, "npm");

        // Changed lockfile with empty packages exercises audit_changed_lock + print_project_audit.
        std::fs::write(
            root.join("package-lock.json"),
            br#"{"lockfileVersion": 3, "packages": {}}"#,
        )
        .expect("update lockfile");
        reviewed.report_changes(root);

        // Deleted lockfile exercises report_changes warning path.
        std::fs::remove_file(root.join("package-lock.json")).expect("remove lockfile");
        reviewed.report_changes(root);

        // Missing lockfile exercises incomplete/empty inventory warning & gap path.
        let err = review_with_source(
            "npm",
            &npm_ci,
            root,
            &default_policy,
            &CleanVulnerabilitySource,
        )
        .err()
        .expect("missing lockfile requires interactive consent");
        assert!(err.to_string().contains("Project dependency review failed"));

        // Frozen flag checks for yarn, bun, and pnpm.
        std::fs::write(root.join("yarn.lock"), b"# yarn lockfile v1\n").expect("yarn.lock");
        let mut yarn_cmd = Command::new("yarn");
        yarn_cmd.arg("--immutable");
        assert!(
            review_with_source(
                "yarn",
                &yarn_cmd,
                root,
                &default_policy,
                &CleanVulnerabilitySource
            )
            .is_err()
        );

        std::fs::write(root.join("bun.lock"), b"{}").expect("bun.lock");
        let mut bun_ci = Command::new("bun");
        bun_ci.arg("ci");
        assert!(
            review_with_source(
                "bun",
                &bun_ci,
                root,
                &default_policy,
                &CleanVulnerabilitySource
            )
            .is_err()
        );

        let mut bun_frozen = Command::new("bun");
        bun_frozen.args(["install", "--frozen-lockfile"]);
        assert!(
            review_with_source(
                "bun",
                &bun_frozen,
                root,
                &default_policy,
                &CleanVulnerabilitySource
            )
            .is_err()
        );

        std::fs::write(root.join("pnpm-lock.yaml"), b"lockfileVersion: '9.0'\n")
            .expect("pnpm-lock.yaml");
        let mut pnpm_cmd = Command::new("pnpm");
        pnpm_cmd.args(["install", "--frozen-lockfile"]);
        assert!(
            review_with_source(
                "pnpm",
                &pnpm_cmd,
                root,
                &default_policy,
                &CleanVulnerabilitySource
            )
            .is_err()
        );

        // FreshSnapshot policy fails closed before lockfile inspection.
        let policy_err = review_with_source(
            "npm",
            &npm_ci,
            root,
            &fresh_policy,
            &CleanVulnerabilitySource,
        )
        .err()
        .expect("fresh_snapshot must fail");
        assert!(policy_err.to_string().contains("fresh snapshot policy"));
    }
}
