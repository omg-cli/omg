use std::path::Path;

use anyhow::{Result, bail, ensure};

use super::{Phase, Plan, is_registry_selector, path_exists_no_follow};

/// Resolve and save the graph without materializing dependencies. A frozen
/// replay then consumes that graph after the caller has reviewed it.
pub(super) fn plan(args: &[String], root: &Path) -> Result<Plan> {
    check_configuration(root)?;
    let migrate_binary =
        !lockfile_present(&root.join("bun.lock"))? && lockfile_present(&root.join("bun.lockb"))?;
    build_plan(args, migrate_binary)
}

fn check_bunfig_dirs(home: Option<&Path>, xdg: Option<&Path>) -> Result<()> {
    if let Some(home) = home {
        check_bunfig(&home.join(".bunfig.toml"))?;
        check_bunfig(&home.join(".config/bunfig.toml"))?;
        check_bunfig(&home.join(".config/bun/bunfig.toml"))?;
    }
    if let Some(xdg) = xdg {
        check_bunfig(&xdg.join(".bunfig.toml"))?;
        check_bunfig(&xdg.join("bunfig.toml"))?;
        check_bunfig(&xdg.join("bun/bunfig.toml"))?;
    }
    Ok(())
}

fn check_configuration(root: &Path) -> Result<()> {
    for directory in root.ancestors() {
        check_bunfig(&directory.join("bunfig.toml"))?;
        for env_file in [
            ".env",
            ".env.local",
            ".env.production",
            ".env.production.local",
            ".env.development",
            ".env.development.local",
            ".env.test",
            ".env.test.local",
        ] {
            let path = directory.join(env_file);
            ensure!(
                !path_exists_no_follow(&path)?,
                "Bun environment file {} cannot be active during dependency review",
                path.display()
            );
        }
    }
    let home = std::env::home_dir();
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from);
    check_bunfig_dirs(home.as_deref(), xdg.as_deref())
}

fn lockfile_present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "Bun lockfile {} must be a regular file",
                path.display()
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn build_plan(args: &[String], migrate_binary: bool) -> Result<Plan> {
    let (action, operands) = args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("Expected a Bun dependency operation"))?;
    let install = matches!(action.as_str(), "install" | "i" | "ci");
    let add = matches!(action.as_str(), "add" | "a");
    let update = matches!(action.as_str(), "update" | "up");
    ensure!(
        install || add || update,
        "Bun dependency review supports install, ci, add and update"
    );

    let mut frozen = action == "ci";
    let mut lock_only = false;
    let mut save_text = migrate_binary;
    let mut resolution_args = vec![
        if update {
            "update"
        } else if add {
            "add"
        } else {
            "install"
        }
        .to_owned(),
    ];
    let mut activation_args = vec!["install".to_owned(), "--frozen-lockfile".to_owned()];
    let mut has_install_selector = false;
    for operand in operands {
        match operand.as_str() {
            "--frozen-lockfile" => frozen = true,
            "--lockfile-only" => lock_only = true,
            "--ignore-scripts" | "--production" | "-p" | "--omit=dev" | "--omit=optional"
            | "--omit=peer" => {
                resolution_args.push(operand.clone());
                activation_args.push(operand.clone());
            }
            "--save-text-lockfile" => save_text = true,
            "--dev" | "-d" | "--optional" | "--peer" | "--exact" | "-E" if add => {
                resolution_args.push(operand.clone());
            }
            "--latest" | "-L" if update => resolution_args.push(operand.clone()),
            selector if is_registry_selector(selector) => {
                has_install_selector |= install;
                resolution_args.push(operand.clone());
            }
            _ => bail!("Unsupported argument for a reviewed Bun dependency operation"),
        }
    }
    ensure!(
        !frozen || install,
        "Bun add and update cannot change a frozen lockfile"
    );
    ensure!(
        !frozen || !has_install_selector,
        "Frozen Bun install cannot accept package selectors"
    );

    let resolve = if !frozen || lock_only || save_text {
        if frozen {
            "install".clone_into(&mut resolution_args[0]);
            resolution_args.push("--frozen-lockfile".to_owned());
        }
        if save_text {
            resolution_args.push("--save-text-lockfile".to_owned());
        }
        resolution_args.push("--lockfile-only".to_owned());
        if !resolution_args.iter().any(|arg| arg == "--ignore-scripts") {
            resolution_args.push("--ignore-scripts".to_owned());
        }
        Some(Phase {
            args: resolution_args,
            env: vec![("BUN_CONFIG_NO_DOTENV", "1"), ("GIT_ALLOW_PROTOCOL", "")],
        })
    } else {
        None
    };
    let activate = (!lock_only).then_some(Phase {
        args: activation_args,
        env: vec![("BUN_CONFIG_NO_DOTENV", "1"), ("GIT_ALLOW_PROTOCOL", "")],
    });
    Ok(Plan {
        resolve,
        activate,
        staging: None,
    })
}

fn check_bunfig(path: &Path) -> Result<()> {
    use anyhow::Context as _;

    let contents = match crate::core::security::npm::read_metadata(path, 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Cannot inspect Bun configuration {}", path.display()));
        }
    };
    let table = std::str::from_utf8(&contents)
        .ok()
        .and_then(|source| toml::from_str::<toml::Table>(source).ok())
        .with_context(|| format!("Cannot read Bun configuration {}", path.display()))?;
    // Allowlist only non-executing, non-registry Bun settings; fail closed on
    // `preload`, `plugins`, `[install.security].scanner`, `[install].registry`,
    // `[install.scopes]`, `[install].cafile`, `[run].shell`, etc.
    for (key, value) in &table {
        match key.as_str() {
            "telemetry" | "logLevel" | "smol" | "test" => {}
            "preload" => {
                ensure!(
                    value.as_array().is_some_and(Vec::is_empty),
                    "Bun configuration {} preloads scripts before dependency review",
                    path.display()
                );
            }
            "install" => {
                let install = value.as_table().with_context(|| {
                    format!(
                        "Bun configuration {} has invalid [install] section",
                        path.display()
                    )
                })?;
                for (install_key, install_value) in install {
                    match install_key.as_str() {
                        "optional" | "dev" | "peer" | "production" | "exact"
                        | "saveTextLockfile" | "frozenLockfile" | "dryRun" | "auto" => {}
                        "preload" => {
                            ensure!(
                                install_value.as_array().is_some_and(Vec::is_empty),
                                "Bun configuration {} preloads scripts before dependency review",
                                path.display()
                            );
                        }
                        _ => bail!(
                            "Bun configuration {} uses unsupported [install].{install_key} setting during dependency review",
                            path.display()
                        ),
                    }
                }
            }
            _ => bail!(
                "Bun configuration {} uses unsupported top-level setting '{key}' during dependency review",
                path.display()
            ),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_args(args: &[&str]) -> Result<Plan> {
        build_plan(
            &args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
            false,
        )
    }

    #[test]
    fn mutable_bun_operations_resolve_without_scripts_then_replay_the_lock() -> Result<()> {
        let phases = plan_args(&["add", "-d", "@scope/library@^1.2", "--ignore-scripts"])?;
        let resolve = phases.resolve.unwrap().args;
        assert_eq!(resolve[0..3], ["add", "-d", "@scope/library@^1.2"]);
        assert!(resolve.iter().any(|arg| arg == "--lockfile-only"));
        assert!(resolve.iter().any(|arg| arg == "--ignore-scripts"));
        assert_eq!(
            phases.activate.unwrap().args,
            ["install", "--frozen-lockfile", "--ignore-scripts"]
        );
        Ok(())
    }

    #[test]
    fn bun_frozen_and_lock_only_operations_avoid_unrequested_phases() -> Result<()> {
        let ci = plan_args(&["ci"])?;
        assert!(ci.resolve.is_none());
        assert_eq!(ci.activate.unwrap().args, ["install", "--frozen-lockfile"]);
        let lock = plan_args(&["install", "--lockfile-only"])?;
        assert!(lock.resolve.is_some());
        assert!(lock.activate.is_none());
        Ok(())
    }

    #[test]
    fn binary_lock_conversion_is_script_free_and_frozen() -> Result<()> {
        let plan = build_plan(&["ci".to_owned()], true)?;
        assert_eq!(
            plan.resolve.unwrap().args,
            [
                "install",
                "--frozen-lockfile",
                "--save-text-lockfile",
                "--lockfile-only",
                "--ignore-scripts"
            ]
        );
        assert_eq!(
            plan.activate.unwrap().args,
            ["install", "--frozen-lockfile"]
        );
        Ok(())
    }

    #[test]
    fn bun_rejects_scope_changing_and_non_registry_arguments() {
        for args in [
            &["add", "--global", "package"][..],
            &["update", "--cwd", "another"][..],
            &["add", "file:../package"][..],
            &["add", "--trust", "package"][..],
            &["install", "--no-save"][..],
            &["install", "--config=another.toml"][..],
        ] {
            assert!(plan_args(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn bun_checks_configured_preloads_without_running_bun() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("bunfig.toml");
        check_bunfig(&path)?;
        std::fs::write(&path, "preload = [\"./setup.ts\"]\n")?;
        assert!(check_bunfig(&path).is_err());
        std::fs::write(&path, "[install.security]\nscanner = \"./evil.ts\"\n")?;
        assert!(check_bunfig(&path).is_err());
        std::fs::write(&path, "[install]\nregistry = \"https://evil.invalid\"\n")?;
        assert!(check_bunfig(&path).is_err());
        std::fs::write(&path, "preload = []\n[install]\nexact = true\n")?;
        check_bunfig(&path)?;
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn bun_plan_configuration_lockfile_and_malformed_bunfig_checks() {
        let sandbox = tempfile::tempdir().expect("tempdir");
        let root = sandbox.path().join("project");
        let home = sandbox.path().join("home");
        let xdg = sandbox.path().join("xdg");
        std::fs::create_dir_all(&root).expect("project dir");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::create_dir_all(&xdg).expect("xdg dir");

        // lockfile_present: absent, regular file, and non-regular directory.
        assert!(!lockfile_present(&root.join("bun.lock")).expect("absent lock"));
        std::fs::write(root.join("bun.lockb"), b"binlock").expect("bin lock");
        assert!(lockfile_present(&root.join("bun.lockb")).expect("present lock"));

        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
            ],
            || {
                let planned = plan(&["install".to_owned()], &root).expect("bun plan with lockb");
                assert!(planned.resolve.is_some());
                assert!(planned.activate.is_some());

                std::fs::write(root.join(".env"), "SECRET=1\n").expect("dotenv");
                assert!(plan(&["install".to_owned()], &root).is_err());
                std::fs::remove_file(root.join(".env")).expect("rm dotenv");
            },
        );
        check_bunfig_dirs(None, None).expect("no home or xdg");

        // Non-regular lockfile directory fails closed.
        std::fs::create_dir(root.join("bun.lock")).expect("lock dir");
        assert!(lockfile_present(&root.join("bun.lock")).is_err());

        // Malformed bunfig sections, install.preload, unknown top-level key, and non-NotFound error.
        let bunfig = root.join("bunfig.toml");
        std::fs::write(&bunfig, "install = \"bad\"\n").expect("bad install");
        assert!(check_bunfig(&bunfig).is_err());
        std::fs::write(&bunfig, "[install]\npreload = []\n").expect("empty install preload");
        check_bunfig(&bunfig).expect("empty install preload ok");
        std::fs::write(&bunfig, "[install]\npreload = [\"./evil.ts\"]\n").expect("install preload");
        assert!(check_bunfig(&bunfig).is_err());
        std::fs::write(&bunfig, "unknownTopLevel = true\n").expect("unknown top");
        assert!(check_bunfig(&bunfig).is_err());

        #[cfg(unix)]
        {
            let regular = root.join("plain-file");
            std::fs::write(&regular, b"x").expect("regular file");
            assert!(lockfile_present(&regular.join("bun.lock")).is_err());
            assert!(check_bunfig(&regular.join("bunfig.toml")).is_err());
        }
    }
}
