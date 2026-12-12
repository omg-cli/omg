use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use tempfile::TempDir;

use super::super::TaskDetector;
use super::super::process::execute_process_in;
use super::super::runtime::{ensure_java_runtime, ensure_node_runtime, matching_path_runtime};

pub(super) fn check_final_environment_paths() {
    use std::os::unix::fs::PermissionsExt as _;
    let owner = tempfile::tempdir().unwrap();
    let data = owner.path().join("data");
    let config = owner.path().join("config");
    let runtime = data.join("versions/node/24.22.3");
    let bin = runtime.join("bin");
    let alternate = owner.path().join("alternate");
    let reviewed_marker = owner.path().join("reviewed");
    let alternate_marker = owner.path().join("unreviewed");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir(&config).unwrap();
    fs::create_dir(&alternate).unwrap();
    for (path, program) in [
        (
            bin.join("node"),
            format!(
                "#!/bin/sh\nif [ \"${{1:-}}\" = --version ]; then printf 'v24.22.3\\n'; else [ \"${{KEPT:-}}\" = task-value ] || exit 9; printf reviewed > '{}'; fi\n",
                reviewed_marker.display()
            ),
        ),
        (
            alternate.join("node"),
            format!(
                "#!/bin/sh\nprintf unreviewed > '{}'\n",
                alternate_marker.display()
            ),
        ),
    ] {
        fs::write(&path, program).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(owner.path().join(".node-version"), "24.22.3\n").unwrap();
    let script = owner.path().join("explicit-script");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf explicit > '{}'\n",
            alternate_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let system_path = format!("{}:/usr/bin:/bin", bin.display());
    temp_env::with_vars(
        [
            ("PATH", Some(std::ffi::OsStr::new(&system_path))),
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
        ],
        || {
            drop(
                crate::runtimes::security::fixture_prepare("node", "24.22.3", &runtime, &runtime)
                    .unwrap(),
            );
            let path = format!("{}:/usr/bin:/bin", alternate.display());
            fs::write(
                owner.path().join("overlay.sh"),
                format!("export PATH='{path}'\n"),
            )
            .unwrap();
            let overlays = [
                format!("[env]\nPATH = '{path}'\n"),
                "[env._]\npath = ['alternate']\n".to_owned(),
                "[env._]\nsource = 'overlay.sh'\n".to_owned(),
            ];
            for overlay in &overlays {
                let document: toml::Value = toml::from_str(overlay).unwrap();
                let parsed =
                    crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
                let error = execute_process_in(
                    "node",
                    &[],
                    &[],
                    Some(&parsed),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("task environment must not replace the admitted Node");
                assert!(
                    format!("{error:#}").contains("Task runtime executable"),
                    "{error:#}"
                );
                assert!(
                    !alternate_marker.exists(),
                    "task environment executed unreviewed Node"
                );
                assert!(!reviewed_marker.exists());
            }
            for overlay in &overlays {
                fs::write(owner.path().join("mise.toml"), overlay).unwrap();
                let error = execute_process_in(
                    "node",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("project environment must not replace the admitted Node");
                assert!(
                    format!("{error:#}").contains("Task runtime executable"),
                    "{error:#}"
                );
                assert!(
                    !alternate_marker.exists(),
                    "project environment executed unreviewed Node"
                );
                fs::remove_file(owner.path().join("mise.toml")).unwrap();
            }
            let document: toml::Value = toml::from_str(&format!(
                "[env]\nPATH = '{system_path}'\nKEPT = 'task-value'\n"
            ))
            .unwrap();
            let parsed = crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
            execute_process_in(
                "node",
                &[],
                &[],
                Some(&parsed),
                owner.path(),
                owner.path(),
                owner.path(),
            )
            .unwrap();
            assert_eq!(fs::read(&reviewed_marker).unwrap(), b"reviewed");
            let missing: toml::Value = toml::from_str(&format!(
                "[env]\nPATH = '{}'\n",
                owner.path().join("missing-bin").display(),
            ))
            .unwrap();
            let missing = crate::config::mise_env::parse_mise_env(&missing, owner.path()).unwrap();
            let error = execute_process_in(
                "node",
                &[],
                &[],
                Some(&missing),
                owner.path(),
                owner.path(),
                owner.path(),
            )
            .expect_err("missing final runtime must not fall back to ambient PATH");
            assert!(format!("{error:#}").contains("missing from its final PATH"));
            fs::remove_file(owner.path().join(".node-version")).unwrap();
            let document: toml::Value = toml::from_str(&overlays[0]).unwrap();
            let parsed = crate::config::mise_env::parse_mise_env(&document, owner.path()).unwrap();
            for name in [
                "node", "nodejs", "python", "python3", "rustc", "cargo", "java", "javac", "erl",
                "erlc", "swift", "swiftc", "go", "ruby", "bun", "pi", "deno", "zig", "dotnet",
                "php",
            ] {
                let executable = alternate.join(name);
                fs::write(
                    &executable,
                    format!(
                        "#!/bin/sh\nprintf unreviewed > '{}'\n",
                        alternate_marker.display(),
                    ),
                )
                .unwrap();
                fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
                let error = execute_process_in(
                    name,
                    &[],
                    &[],
                    Some(&parsed),
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("unpinned runtime or alias still requires managed advisory authority");
                assert!(
                    format!("{error:#}").contains("lacks managed advisory authority"),
                    "{name}: {error:#}"
                );
                assert!(
                    !alternate_marker.exists(),
                    "unreviewed runtime alias {name} executed"
                );
            }
            let ordinary = alternate.join("omg-ordinary-fixture");
            fs::write(
                &ordinary,
                format!(
                    "#!/bin/sh\nprintf ordinary > '{}'\n",
                    alternate_marker.display(),
                ),
            )
            .unwrap();
            fs::set_permissions(ordinary, fs::Permissions::from_mode(0o755)).unwrap();
            execute_process_in(
                "omg-ordinary-fixture",
                &[],
                &[],
                Some(&parsed),
                owner.path(),
                owner.path(),
                owner.path(),
            )
            .unwrap();
            assert_eq!(fs::read(&alternate_marker).unwrap(), b"ordinary");
            fs::remove_file(&alternate_marker).unwrap();
            execute_process_in(
                script.to_str().unwrap(),
                &[],
                &[],
                Some(&parsed),
                owner.path(),
                owner.path(),
                owner.path(),
            )
            .unwrap();
            assert_eq!(fs::read(&alternate_marker).unwrap(), b"explicit");
        },
    );
}

pub(super) fn check_repeated_tasks() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let owner = TempDir::new()?;
    let project = owner.path().join("project");
    let data = owner.path().join("data");
    let config = owner.path().join("config");
    let empty = owner.path().join("empty-bin");
    for dir in [&project, &config, &empty, &data] {
        fs::create_dir(dir)?;
    }
    temp_env::with_vars(
        [
            ("PATH", Some(empty.as_os_str())),
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
        ],
        || -> Result<()> {
            let executable = |path: PathBuf, body: &str| -> Result<()> {
                fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
                Ok(())
            };
            for (runtime, version) in [("node", "24.22.3"), ("bun", "1.2.3"), ("java", "21")] {
                let root = data.join("versions").join(runtime).join(version);
                let bin = if runtime == "bun" {
                    root.clone()
                } else {
                    root.join("bin")
                };
                fs::create_dir_all(&bin)?;
                executable(
                    bin.join(runtime),
                    &format!("printf '%s\\n' '{runtime}' >> ran"),
                )?;
                if runtime == "node" {
                    executable(bin.join("npm"), r#"exec node "$@""#)?;
                }
                drop(crate::runtimes::security::fixture_prepare(
                    runtime, version, &root, &root,
                )?);
            }
            let manifest = project.join("package.json");
            fs::write(&manifest, r#"{"scripts":{"build:prod":"fixture"}}"#)?;
            for manager in ["npm", "bun"] {
                if manager == "bun" {
                    fs::write(project.join("bun.lock"), "{}")?;
                }
                let detector = TaskDetector::new(project.clone())?;
                for _ in 0..2 {
                    let task = detector.resolve("build:prod", None, false)?.remove(0);
                    assert_eq!(task.command, manager);
                    execute_process_in(
                        &task.command,
                        &task.args,
                        &[],
                        None,
                        &project,
                        &project,
                        &project,
                    )?;
                }
            }
            fs::remove_file(manifest)?;
            for request in ["21", "21.0"] {
                fs::write(project.join(".java-version"), request)?;
                execute_process_in("java", &[], &[], None, &project, &project, &project)?;
            }
            assert!(
                ensure_java_runtime("21.0.5")
                    .unwrap_err()
                    .to_string()
                    .contains("feature number")
            );
            assert_eq!(
                fs::read_to_string(project.join("ran"))?,
                "node\nnode\nbun\nbun\njava\njava\n"
            );
            Ok(())
        },
    )
}

pub(super) fn check_reviewed_path_probe() {
    use std::os::unix::fs::PermissionsExt as _;
    let owner = tempfile::tempdir().unwrap();
    let data = owner.path().join("data");
    let config = owner.path().join("config");
    let runtime = data.join("versions/node/24.22.3");
    let bin = runtime.join("bin");
    let marker = owner.path().join("reviewed-probe-executed");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir(&config).unwrap();
    let executable = bin.join("node");
    std::fs::write(
        &executable,
        format!(
            "#!/bin/sh\nprintf reviewed > '{}'\nprintf 'v24.22.3\\n'\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
    temp_env::with_vars(
        [
            ("PATH", Some(bin.as_os_str())),
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
        ],
        || {
            drop(
                crate::runtimes::security::fixture_prepare("node", "24.22.3", &runtime, &runtime)
                    .unwrap(),
            );
            assert_eq!(
                matching_path_runtime("node", "24.22.3").as_deref(),
                Some("24.22.3")
            );
            assert_eq!(
                matching_path_runtime("node", "latest").as_deref(),
                Some("24.22.3")
            );
            assert_eq!(ensure_node_runtime("lts").unwrap(), "24.22.3");
            assert_eq!(ensure_node_runtime("v24.22.3").unwrap(), "24.22.3");
            assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
            assert!(matching_path_runtime("node", "24.22.4").is_none());
            std::fs::remove_file(&marker).unwrap();
            std::fs::write(
                &executable,
                format!(
                    "#!/bin/sh\nprintf changed > '{}'\nprintf 'v24.22.3\\n'\n",
                    marker.display()
                ),
            )
            .unwrap();
            assert!(matching_path_runtime("node", "24.22.3").is_none());
            assert!(
                !marker.exists(),
                "changed runtime executed without renewed review"
            );
            let missing_interpreter = owner.path().join("missing-interpreter");
            assert!(!missing_interpreter.exists());
            for invalid_executable in [
                b"invalid executable image".to_vec(),
                b"#!/bin/sh\nexit 7\n".to_vec(),
                format!("#!{}\n", missing_interpreter.display()).into_bytes(),
                b"#!/bin/sh\nprintf '\\377'\n".to_vec(),
            ] {
                std::fs::write(&executable, invalid_executable).unwrap();
                drop(
                    crate::runtimes::security::fixture_prepare(
                        "node", "24.22.3", &runtime, &runtime,
                    )
                    .unwrap(),
                );
                assert!(matching_path_runtime("node", "24.22.3").is_none());
                assert!(!marker.exists());
            }
        },
    );
}
