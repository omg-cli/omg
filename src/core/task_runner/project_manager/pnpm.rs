//! Resolve pnpm's lock before starting the script-enabled install.

use std::path::Path;

use anyhow::{Context, Result, ensure};

use super::{NODE_NO_SUBPROCESSES, Phase, Plan, is_registry_selector, path_exists_no_follow};
use crate::core::security::project_lock::metadata;

const RESOLUTION_OPTIONS: &[&str] = &[
    "--save-dev",
    "--save-prod",
    "--save-optional",
    "--save-peer",
    "--save-exact",
    "--latest",
    "--interactive",
    "-D",
    "-P",
    "-O",
    "-E",
    "-i",
];

const INSTALL_OPTIONS: &[&str] = &[
    "--prod",
    "--dev",
    "--no-optional",
    "--offline",
    "--prefer-offline",
    "--ignore-scripts",
];

fn phase(mut args: Vec<String>, resolving: bool) -> Phase {
    args.extend([
        "--ignore-pnpmfile".to_owned(),
        "--config.manage-package-manager-versions=false".to_owned(),
        "--config.block-exotic-subdeps=true".to_owned(),
    ]);
    let mut env = vec![("COREPACK_ENABLE_AUTO_PIN", "0")];
    if resolving {
        // Node.js v24 Permission Model denies subprocesses unless explicitly allowed.
        env.extend([
            ("NODE_OPTIONS", NODE_NO_SUBPROCESSES),
            ("GIT_ALLOW_PROTOCOL", ""),
        ]);
    }
    Phase { args, env }
}

fn inspect_rc(directory: &Path, paths: &[&str]) -> Result<()> {
    for path in paths {
        let Some(bytes) = metadata(directory, &[path])? else {
            continue;
        };
        let config = std::str::from_utf8(&bytes).context("pnpm configuration is not UTF-8")?;
        ensure!(
            config.lines().all(|line| {
                let line = line.trim();
                line.is_empty() || line.starts_with(['#', ';'])
            }),
            "Reviewed pnpm operations require defaults in rc files that can redirect the lockfile or inject hooks"
        );
    }
    Ok(())
}

fn workspace_pattern(raw: &str) -> bool {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix('\'')
        .and_then(|pattern| pattern.strip_suffix('\''))
        .or_else(|| {
            raw.strip_prefix('"')
                .and_then(|pattern| pattern.strip_suffix('"'))
        })
        .unwrap_or(raw);
    let raw = raw.strip_prefix('!').unwrap_or(raw);
    let raw = raw.strip_prefix("./").unwrap_or(raw);
    raw.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !matches!(component, "node_modules" | "target")
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-*?".contains(&byte))
    })
}

fn inspect_workspace(directory: &Path) -> Result<()> {
    let Some(bytes) = metadata(directory, &["pnpm-workspace.yaml"])? else {
        return Ok(());
    };
    let config =
        std::str::from_utf8(&bytes).context("pnpm workspace configuration is not UTF-8")?;
    let mut package_patterns = false;
    ensure!(
        config.lines().all(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                true
            } else if line == "packages:" && !package_patterns {
                package_patterns = true;
                true
            } else {
                package_patterns && line.strip_prefix("  - ").is_some_and(workspace_pattern)
            }
        }),
        "Reviewed pnpm workspaces support a plain packages list. Other settings may redirect dependency resolution"
    );
    Ok(())
}

fn check_configuration(root: &Path) -> Result<()> {
    let home = std::env::home_dir().context("Cannot inspect pnpm home configuration")?;
    for directory in root.ancestors() {
        inspect_rc(directory, &[".npmrc"])?;
        inspect_workspace(directory)?;
        ensure!(
            !path_exists_no_follow(&directory.join(".pnpmfile.cjs"))?
                && !path_exists_no_follow(&directory.join(".pnpmfile.mjs"))?,
            "Reviewed pnpm operations cannot execute project pnpmfile hooks"
        );
    }
    inspect_rc(
        &home,
        &[
            ".npmrc",
            ".config/pnpm/rc",
            ".config/pnpm/config.yaml",
            "Library/Preferences/pnpm/rc",
            "Library/Preferences/pnpm/config.yaml",
        ],
    )?;
    inspect_rc(Path::new("/etc"), &["npmrc"])?;
    inspect_rc(Path::new("/usr/local/etc"), &["npmrc"])?;
    for key in ["XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"] {
        if let Some(directory) = std::env::var_os(key) {
            inspect_rc(
                Path::new(&directory),
                &[
                    "pnpm/rc",
                    "pnpm/config.yaml",
                    "pnpm/config/rc",
                    "pnpm/config/config.yaml",
                ],
            )?;
        }
    }
    if let Some(directory) = std::env::var_os("PNPM_HOME") {
        inspect_rc(Path::new(&directory), &["config/rc", "config/config.yaml"])?;
    }
    ensure!(
        !std::env::vars_os().any(|(name, _)| {
            let name = name.to_string_lossy().to_ascii_lowercase();
            name.starts_with("npm_config_")
                || name.starts_with("pnpm_config_")
                || name == "pnpm_workspace_dir"
        }),
        "Reviewed pnpm operations require npm and pnpm configuration overrides to be unset"
    );
    Ok(())
}

pub(super) fn plan(args: &[String], root: &Path) -> Result<Plan> {
    check_configuration(root)?;
    build_plan(args)
}

fn build_plan(args: &[String]) -> Result<Plan> {
    let (action, flags) = args
        .split_first()
        .map_or(("install", &[][..]), |(action, flags)| {
            (action.as_str(), flags)
        });
    let install = matches!(action, "install" | "i" | "in" | "ci");
    ensure!(
        install
            || matches!(
                action,
                "add" | "update" | "up" | "upgrade" | "upgrade-interactive" | "update-interactive"
            ),
        "Unsupported pnpm dependency operation"
    );
    let action = if install { "install" } else { action };
    let mut resolve = vec![action.to_owned()];
    let mut activate = vec!["install".to_owned(), "--frozen-lockfile".to_owned()];
    let ci = args.first().is_some_and(|arg| arg == "ci");
    let mut frozen = ci;
    let mut lock_only = false;
    for flag in flags {
        match flag.as_str() {
            "--frozen-lockfile" => frozen = true,
            "--lockfile-only" => lock_only = true,
            "--no-frozen-lockfile" if !ci => frozen = false,
            flag if INSTALL_OPTIONS.contains(&flag) => {
                resolve.push(flag.to_owned());
                activate.push(flag.to_owned());
            }
            flag if !install
                && (RESOLUTION_OPTIONS.contains(&flag) || is_registry_selector(flag)) =>
            {
                resolve.push(flag.to_owned());
            }
            _ => anyhow::bail!(
                "Unsupported pnpm option or package selector for a reviewed dependency operation"
            ),
        }
    }
    ensure!(
        !frozen || install,
        "Frozen pnpm mode only applies to install"
    );
    ensure!(
        !(frozen && lock_only),
        "Frozen pnpm lockfile-only validation is unsupported by the reviewed workflow"
    );
    let resolve = if frozen {
        None
    } else {
        resolve.push("--lockfile-only".to_owned());
        if !resolve.iter().any(|arg| arg == "--ignore-scripts") {
            resolve.push("--ignore-scripts".to_owned());
        }
        resolve.push("--no-frozen-lockfile".to_owned());
        Some(phase(resolve, true))
    };
    let activate = if lock_only {
        None
    } else {
        Some(phase(activate, false))
    };
    Ok(Plan {
        resolve,
        activate,
        staging: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invocation(args: &[&str]) -> Result<Plan> {
        build_plan(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn mutable_update_resolves_without_hooks_and_installs_from_the_frozen_lock() -> Result<()> {
        let plan = invocation(&["update", "@scope/example@^2", "--latest", "--offline"])?;
        let resolve = plan.resolve.expect("update must resolve");
        assert!(resolve.args.iter().any(|arg| arg == "--lockfile-only"));
        assert!(resolve.args.iter().any(|arg| arg == "--ignore-scripts"));
        assert!(resolve.args.iter().any(|arg| arg == "--ignore-pnpmfile"));
        assert!(
            resolve.env.iter().any(|(key, value)| {
                *key == "NODE_OPTIONS" && value.starts_with("--permission ")
            })
        );
        let activate = plan.activate.expect("update must install");
        assert_eq!(
            &activate.args[..3],
            ["install", "--frozen-lockfile", "--offline"]
        );
        assert!(!activate.args.iter().any(|arg| arg == "--latest"));
        Ok(())
    }

    #[test]
    fn honors_lock_only_and_refuses_unbound_configuration_or_git_inputs() -> Result<()> {
        let plan = invocation(&["install", "--lockfile-only"])?;
        assert!(plan.resolve.is_some());
        assert!(plan.activate.is_none());
        assert!(invocation(&["ci"])?.resolve.is_none());
        assert!(invocation(&["ci", "--lockfile-only"]).is_err());
        assert!(invocation(&["ci", "--no-frozen-lockfile"]).is_err());
        assert!(
            invocation(&["install", "--frozen-lockfile", "--no-frozen-lockfile"])?
                .resolve
                .is_some()
        );
        assert!(invocation(&["install", "--dir", "other"]).is_err());
        assert!(invocation(&["add", "example@github:source/project"]).is_err());
        assert!(invocation(&["update", "--config.ignore-scripts=false"]).is_err());
        Ok(())
    }

    #[test]
    fn refuses_workspace_scope_and_hook_overrides() -> Result<()> {
        let project = tempfile::tempdir()?;
        let workspace = project.path().join("pnpm-workspace.yaml");
        std::fs::write(&workspace, "packages:\n  - 'packages/*'\n")?;
        inspect_workspace(project.path())?;
        std::fs::write(&workspace, "packages:\n  - '../outside'\n")?;
        assert!(inspect_workspace(project.path()).is_err());
        std::fs::write(&workspace, "sharedWorkspaceLockfile: false\n")?;
        assert!(inspect_workspace(project.path()).is_err());
        std::fs::write(project.path().join(".npmrc"), "lockfile-dir=/elsewhere\n")?;
        assert!(inspect_rc(project.path(), &[".npmrc"]).is_err());
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn pnpm_plan_and_configuration_checks_cover_rc_workspace_and_env_guards() {
        let sandbox = tempfile::tempdir().expect("tempdir");
        let root = sandbox.path().join("project");
        let home = sandbox.path().join("home");
        let xdg = sandbox.path().join("xdg");
        let pnpm_home = sandbox.path().join("pnpm_home");
        std::fs::create_dir_all(&root).expect("project dir");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::create_dir_all(&xdg).expect("xdg dir");
        std::fs::create_dir_all(&pnpm_home).expect("pnpm_home dir");

        // Absent rc and absent workspace config succeed.
        inspect_rc(&root, &[".npmrc"]).expect("absent rc");
        inspect_workspace(&root).expect("absent workspace");

        // Comment-only rc and double-quoted workspace pattern with comments succeed.
        std::fs::write(root.join(".npmrc"), "# comment\n\n; semicolon\n").expect("rc");
        inspect_rc(&root, &[".npmrc"]).expect("comment-only rc");
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "# header\n\npackages:\n  - \"packages/*\"\n",
        )
        .expect("workspace");
        inspect_workspace(&root).expect("double-quoted workspace");

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
                ("PNPM_HOME", Some(pnpm_home.as_os_str())),
                ("LOCALAPPDATA", None),
                ("APPDATA", None),
                ("npm_config_registry", None),
                ("pnpm_config_registry", None),
                ("pnpm_workspace_dir", None),
            ],
            || {
                let planned = plan(&["install".to_owned()], &root).expect("clean pnpm plan");
                assert!(planned.resolve.is_some());
                assert!(planned.activate.is_some());

                std::fs::write(root.join(".pnpmfile.cjs"), "module.exports = {};\n")
                    .expect("cjs hook");
                assert!(plan(&["install".to_owned()], &root).is_err());
                std::fs::remove_file(root.join(".pnpmfile.cjs")).expect("rm cjs");

                std::fs::write(root.join(".pnpmfile.mjs"), "export default {};\n")
                    .expect("mjs hook");
                assert!(plan(&["install".to_owned()], &root).is_err());
                std::fs::remove_file(root.join(".pnpmfile.mjs")).expect("rm mjs");

                // Disallowed setting in home .npmrc and XDG pnpm/rc fail closed.
                std::fs::write(home.join(".npmrc"), "registry=https://evil.test\n")
                    .expect("home rc");
                assert!(plan(&["install".to_owned()], &root).is_err());
                std::fs::remove_file(home.join(".npmrc")).expect("rm home rc");

                std::fs::create_dir_all(xdg.join("pnpm")).expect("xdg pnpm");
                std::fs::write(xdg.join("pnpm/rc"), "registry=https://evil.test\n")
                    .expect("xdg rc");
                assert!(plan(&["install".to_owned()], &root).is_err());
                std::fs::remove_file(xdg.join("pnpm/rc")).expect("rm xdg rc");
            },
        );

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
                ("PNPM_HOME", Some(pnpm_home.as_os_str())),
                (
                    "npm_config_registry",
                    Some(std::ffi::OsStr::new("https://evil.test")),
                ),
            ],
            || {
                assert!(plan(&["install".to_owned()], &root).is_err());
            },
        );
    }
}
