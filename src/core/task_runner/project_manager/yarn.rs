use std::path::Path;

use anyhow::{Context, Result, bail, ensure};

use super::{NODE_NO_SUBPROCESSES, Phase, Plan, is_registry_selector, path_exists_no_follow};
use crate::core::security::project_lock::metadata;

const SAFE_ENV: &[(&str, &str)] = &[
    ("YARN_IGNORE_PATH", "1"),
    ("YARN_RC_FILENAME", ".yarnrc.yml"),
    ("YARN_PLUGINS", ""),
    ("YARN_ENABLE_CONSTRAINTS_CHECKS", "0"),
    ("YARN_CHECKSUM_BEHAVIOR", "throw"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Classic,
    Modern,
}

fn format(root: &Path) -> Result<Format> {
    let manifest = metadata(root, &["package.json"])?;
    if let Some(bytes) = manifest {
        let manifest: serde_json::Value = serde_json::from_slice(&bytes)?;
        if let Some(pin) = manifest["packageManager"].as_str()
            && let Some(version) = pin.strip_prefix("yarn@")
        {
            let version = version.split_once('+').map_or(version, |(base, _)| base);
            let version =
                semver::Version::parse(version).context("Expected an exact Yarn version")?;
            return Ok(if version.major == 1 {
                Format::Classic
            } else {
                Format::Modern
            });
        }
    }
    let lock = metadata(root, &["yarn.lock"])?;
    if lock.as_deref().is_some_and(|bytes| {
        bytes
            .split(|byte| *byte == b'\n')
            .take(8)
            .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == b"# yarn lockfile v1")
    }) {
        Ok(Format::Classic)
    } else if lock.is_some() {
        Ok(Format::Modern)
    } else {
        bail!("Pin Yarn in package.json before resolving a project without yarn.lock")
    }
}

fn check_configuration(root: &Path) -> Result<()> {
    let home = std::env::home_dir().context("Unable to inspect Yarn home configuration")?;
    for directory in root.ancestors().chain(std::iter::once(home.as_path())) {
        ensure!(
            !path_exists_no_follow(&directory.join(".npmrc"))?
                && !path_exists_no_follow(&directory.join(".yarnrc"))?
                && !path_exists_no_follow(&directory.join(".env.yarn"))?,
            "Yarn project review requires a configuration without legacy rc or environment injection files"
        );
        let Some(bytes) = metadata(directory, &[".yarnrc.yml"])? else {
            continue;
        };
        let config = std::str::from_utf8(&bytes).context("Yarn rc must be UTF-8")?;
        ensure!(
            config.lines().all(|line| {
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
            }),
            "Yarn project review cannot establish execution behavior for this .yarnrc.yml"
        );
    }
    ensure!(
        !path_exists_no_follow(&Path::new("/etc").join("npmrc"))?
            && !path_exists_no_follow(&Path::new("/usr/local/etc").join("npmrc"))?,
        "Yarn project review cannot establish execution behavior with system npmrc present"
    );
    Ok(())
}

pub(super) fn plan(args: &[String], root: &Path) -> Result<Plan> {
    check_configuration(root)?;
    build_plan(args, format(root)?)
}

fn build_plan(args: &[String], format: Format) -> Result<Plan> {
    let (requested, options) = args
        .split_first()
        .map_or(("install", &[][..]), |(head, tail)| (head.as_str(), tail));
    let action = match (format, requested) {
        (_, "install" | "add") => requested,
        (Format::Classic, "upgrade" | "update" | "up") => "upgrade",
        (Format::Modern, "up" | "upgrade" | "update") => "up",
        _ => bail!("Yarn {requested} does not support script-free project review"),
    };
    let mut resolver_args = vec![action.to_owned()];
    let mut frozen = false;
    let mut no_build_mode = None;
    for arg in options {
        match arg.as_str() {
            "--immutable" | "--frozen-lockfile" if action == "install" => frozen = true,
            "--ignore-scripts" if format == Format::Classic => {
                ensure!(
                    no_build_mode.is_none_or(|prev| prev == "--ignore-scripts"),
                    "Conflicting Yarn execution mode flags"
                );
                no_build_mode = Some("--ignore-scripts");
            }
            "--mode=update-lockfile" if format == Format::Modern => {
                ensure!(
                    no_build_mode.is_none_or(|prev| prev == "--mode=update-lockfile"),
                    "Conflicting Yarn --mode flags"
                );
                no_build_mode = Some("--mode=update-lockfile");
            }
            "--mode=skip-build" if format == Format::Modern => {
                ensure!(
                    no_build_mode.is_none_or(|prev| prev == "--mode=skip-build"),
                    "Conflicting Yarn --mode flags"
                );
                no_build_mode = Some("--mode=skip-build");
            }
            flag if action == "add"
                && matches!(
                    flag,
                    "--dev" | "-D" | "--peer" | "-P" | "--optional" | "-O" | "--exact" | "-E"
                ) =>
            {
                resolver_args.push(arg.clone());
            }
            "--recursive" | "-R" if action == "up" => resolver_args.push(arg.clone()),
            "--latest" | "-L" if action == "upgrade" => resolver_args.push(arg.clone()),
            selector if action != "install" && is_registry_selector(selector) => {
                resolver_args.push(arg.clone());
            }
            _ => bail!("Yarn option or selector cannot be preserved in a reviewed install"),
        }
    }
    ensure!(
        !frozen || no_build_mode != Some("--mode=update-lockfile"),
        "Yarn cannot update and freeze the lockfile in the same operation"
    );
    let mut activate_args = vec!["install".into()];
    activate_args.push(
        match format {
            Format::Classic => "--frozen-lockfile",
            Format::Modern => "--immutable",
        }
        .into(),
    );
    let mut staging = None;
    let resolve = if frozen {
        None
    } else {
        match format {
            Format::Classic => {
                // Stage Yarn Classic resolution into a private temporary modules
                // folder so ./node_modules is never populated before OMG-CVE approval.
                let dir = tempfile::Builder::new()
                    .prefix("omg-yarn-classic-")
                    .tempdir()
                    .context("Cannot create staging directory for Yarn Classic resolution")?;
                let modules_folder = dir
                    .path()
                    .to_str()
                    .context("Yarn Classic staging directory path is not UTF-8")?
                    .to_owned();
                resolver_args.extend([
                    "--ignore-scripts".into(),
                    "--modules-folder".into(),
                    modules_folder,
                ]);
                staging = Some(dir);
            }
            Format::Modern => {
                // Always resolve lockfile-only before OMG-CVE review; never
                // materialize packages via --mode=skip-build prior to approval.
                resolver_args.push("--mode=update-lockfile".into());
            }
        }
        let mut env = SAFE_ENV.to_vec();
        // Git fetchers can prepare external projects during Yarn's fetch phase.
        // Node denies their subprocesses even when the fetch is not a lifecycle phase.
        env.push(("NODE_OPTIONS", NODE_NO_SUBPROCESSES));
        env.push(("GIT_ALLOW_PROTOCOL", ""));
        if format == Format::Modern {
            // Yarn normally uses workers for archive conversion. Keep the
            // resolver within the permission-limited Node process.
            env.push(("YARN_TASK_POOL_MODE", "async"));
            env.push(("YARN_ENABLE_IMMUTABLE_INSTALLS", "0"));
        }
        Some(Phase {
            args: resolver_args,
            env,
        })
    };
    let lock_only = no_build_mode == Some("--mode=update-lockfile");
    if let Some(mode) = no_build_mode
        && !lock_only
    {
        // Preserve caller script suppression (--ignore-scripts / --mode=skip-build)
        // through both resolution and post-approval activation.
        activate_args.push(mode.into());
    }
    let activate = (!lock_only).then(|| Phase {
        args: activate_args,
        env: SAFE_ENV.to_vec(),
    });
    Ok(Plan {
        resolve,
        activate,
        staging,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yarn_review_uses_frozen_activation_and_preserves_script_opt_out() -> Result<()> {
        let command = |args: &[&str], format| {
            build_plan(
                &args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
                format,
            )
        };
        let modern = command(&["up", "lodash"], Format::Modern)?;
        let resolver = modern.resolve.expect("mutable resolution");
        assert_eq!(resolver.args, ["up", "lodash", "--mode=update-lockfile"]);
        assert!(
            resolver
                .env
                .contains(&("NODE_OPTIONS", NODE_NO_SUBPROCESSES))
        );
        assert!(resolver.env.contains(&("YARN_CHECKSUM_BEHAVIOR", "throw")));
        let modern_activate = modern.activate.expect("immutable activation");
        assert_eq!(modern_activate.args, ["install", "--immutable"]);
        assert!(
            modern_activate
                .env
                .contains(&("YARN_CHECKSUM_BEHAVIOR", "throw"))
        );
        // Modern --mode=skip-build still resolves lockfile-only first and keeps
        // --mode=skip-build on post-approval activation.
        let modern_skip = command(&["up", "lodash", "--mode=skip-build"], Format::Modern)?;
        assert_eq!(
            modern_skip.resolve.expect("lockfile-only resolution").args,
            ["up", "lodash", "--mode=update-lockfile"]
        );
        assert_eq!(
            modern_skip.activate.expect("skip-build activation").args,
            ["install", "--immutable", "--mode=skip-build"]
        );
        // Modern --mode=update-lockfile skips activation.
        let modern_lock_only = command(&["install", "--mode=update-lockfile"], Format::Modern)?;
        assert!(modern_lock_only.resolve.is_some());
        assert!(modern_lock_only.activate.is_none());

        // Classic stages modules into a private tempdir during resolution so
        // project node_modules is never populated before approval.
        let classic = command(&["add", "-D", "lodash"], Format::Classic)?;
        let classic_resolve = classic.resolve.expect("mutable resolution");
        assert_eq!(
            &classic_resolve.args[..4],
            ["add", "-D", "lodash", "--ignore-scripts"]
        );
        assert_eq!(classic_resolve.args[4], "--modules-folder");
        assert!(classic.staging.is_some());
        assert_eq!(
            classic.activate.expect("frozen activation").args,
            ["install", "--frozen-lockfile"]
        );

        // Classic --ignore-scripts preserves script suppression through both
        // staged resolution and post-approval activation.
        let classic_no_scripts = command(
            &["add", "-D", "lodash", "--ignore-scripts"],
            Format::Classic,
        )?;
        let cns_resolve = classic_no_scripts.resolve.expect("staged resolution");
        assert_eq!(
            &cns_resolve.args[..4],
            ["add", "-D", "lodash", "--ignore-scripts"]
        );
        assert_eq!(cns_resolve.args[4], "--modules-folder");
        assert_eq!(
            classic_no_scripts
                .activate
                .expect("script-suppressed frozen activation")
                .args,
            ["install", "--frozen-lockfile", "--ignore-scripts"]
        );

        let frozen = command(
            &["install", "--immutable", "--mode=skip-build"],
            Format::Modern,
        )?;
        assert!(frozen.resolve.is_none());
        assert_eq!(
            frozen.activate.expect("immutable no-build activation").args,
            ["install", "--immutable", "--mode=skip-build"]
        );
        assert!(command(&["up", "--cwd", "../other"], Format::Modern).is_err());
        assert!(command(&["add", "./evil.tgz"], Format::Modern).is_err());
        assert!(command(&["add", "../local-pkg"], Format::Classic).is_err());
        assert!(
            command(
                &["install", "--mode=update-lockfile", "--mode=skip-build"],
                Format::Modern
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn yarn_format_configuration_and_plan_cover_classic_modern_and_rc_guards() {
        let sandbox = tempfile::tempdir().expect("tempdir");
        let root = sandbox.path().join("project");
        let home = sandbox.path().join("home");
        std::fs::create_dir_all(&root).expect("project dir");
        std::fs::create_dir_all(&home).expect("home dir");

        // No manifest and no yarn.lock fails closed.
        assert!(format(&root).is_err());

        // Classic and Modern detected from yarn.lock (including package.json without packageManager).
        std::fs::write(root.join("package.json"), br#"{"name":"demo"}"#).expect("plain pkg");
        std::fs::write(root.join("yarn.lock"), "# yarn lockfile v1\r\n").expect("classic lock");
        assert!(format(&root).expect("classic") == Format::Classic);
        std::fs::write(root.join("yarn.lock"), "__metadata:\n  version: 8\n").expect("modern lock");
        assert!(format(&root).expect("modern") == Format::Modern);

        // Classic and Modern detected from packageManager pin (with optional +sha suffix).
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"demo","packageManager":"yarn@1.22.22"}"#,
        )
        .expect("classic pin");
        assert!(format(&root).expect("classic pin") == Format::Classic);
        std::fs::write(
            root.join("package.json"),
            br#"{"name":"demo","packageManager":"yarn@4.5.0+sha256.deadbeef"}"#,
        )
        .expect("modern pin");
        assert!(format(&root).expect("modern pin") == Format::Modern);

        // Classic upgrade, Modern up -R, add --dev, unsupported verb, and add-only flag on install.
        let classic_up = build_plan(
            &[
                "upgrade".to_owned(),
                "--latest".to_owned(),
                "lodash".to_owned(),
            ],
            Format::Classic,
        )
        .expect("classic upgrade");
        assert!(classic_up.resolve.is_some());
        let modern_up = build_plan(
            &["up".to_owned(), "-R".to_owned(), "lodash".to_owned()],
            Format::Modern,
        )
        .expect("modern up -R");
        assert!(modern_up.resolve.is_some());
        let modern_add = build_plan(
            &["add".to_owned(), "--dev".to_owned(), "lodash".to_owned()],
            Format::Modern,
        )
        .expect("modern add --dev");
        assert!(modern_add.resolve.is_some());
        assert!(build_plan(&["dlx".to_owned()], Format::Modern).is_err());
        assert!(build_plan(&["install".to_owned(), "--dev".to_owned()], Format::Modern).is_err());

        // Configuration checks + full plan() entry point.
        std::fs::write(
            root.join(".yarnrc.yml"),
            "# comment\n\nnodeLinker: node-modules\nenableGlobalCache: true\nenableTelemetry: false\n",
        )
        .expect("valid yarnrc");
        temp_env::with_vars([("HOME", Some(home.as_os_str()))], || {
            let planned = plan(&["install".to_owned()], &root).expect("clean yarn plan");
            assert!(planned.resolve.is_some());
            assert!(planned.activate.is_some());

            std::fs::write(
                root.join(".yarnrc.yml"),
                "nodeLinker: pnp\nenableGlobalCache: false\nenableTelemetry: true\n",
            )
            .expect("pnp yarnrc");
            check_configuration(&root).expect("pnp yarnrc valid");

            std::fs::write(root.join(".yarnrc.yml"), "nodeLinker: pnpm\n").expect("pnpm linker");
            check_configuration(&root).expect("pnpm linker valid");

            std::fs::write(root.join(".yarnrc.yml"), "unsafeHttpWhitelist: []\n")
                .expect("bad yarnrc");
            assert!(check_configuration(&root).is_err());
            std::fs::remove_file(root.join(".yarnrc.yml")).expect("rm yarnrc");

            std::fs::write(root.join(".env.yarn"), "FOO=1\n").expect("env yarn");
            assert!(check_configuration(&root).is_err());
            std::fs::remove_file(root.join(".env.yarn")).expect("rm env yarn");
        });
    }
}
