use std::path::PathBuf;

#[cfg(unix)]
#[test]
fn task_runtime_cannot_be_replaced_by_final_environment_paths() {
    const NAME: &str =
        "core::task_runner::tests::task_runtime_cannot_be_replaced_by_final_environment_paths";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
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
                "node",
                "nodejs",
                "python",
                "python3",
                "rustc",
                "cargo",
                "java",
                "javac",
                "erl",
                "erlc",
                "swift",
                "swiftc",
                "go",
                "ruby",
                "bun",
                "pi",
                "deno",
                "zig",
                "dotnet",
                "php",
                "python3.12",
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

#[cfg(unix)]
#[test]
fn task_preserves_real_python_virtualenv_prefix_and_local_packages() {
    const NAME: &str =
        "core::task_runner::tests::task_preserves_real_python_virtualenv_prefix_and_local_packages";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    let owner = tempfile::tempdir().unwrap();
    let data = owner.path().join("data");
    let config = owner.path().join("config");
    fs::create_dir(&config).unwrap();
    #[cfg(target_os = "macos")]
    let (version, major_minor, runtime) = {
        // Apple framework images depend on their original relative library
        // layout. Extract the complete pinned relocatable distribution.
        const SIZE: u64 = 16_617_745;
        const SHA256: &str = "7f5ec658219bdb1d1142c6abab89680322166c78350a017fb0af3c869dceee41";
        let archive = PathBuf::from(
            std::env::var_os("OMG_MACOS_PYTHON_FIXTURE_ARCHIVE")
                .expect("provision the pinned macOS CPython archive before this test"),
        );
        assert!(archive.is_absolute(), "fixture archive must be absolute");
        let (digest, size) = crate::runtimes::security::file_digest(&archive, SIZE)
            .expect("fixture archive must be a bounded regular file");
        assert_eq!((digest.as_str(), size), (SHA256, SIZE));
        let runtime = data.join("versions/python/3.13.7");
        crate::runtimes::common::extract_component_tar_gz(
            &archive,
            &runtime,
            256 * 1024 * 1024,
            &|path| crate::core::archive::stripped_archive_path(path, 1),
        )
        .expect("extract the complete authenticated relocatable CPython fixture");
        crate::runtimes::common::require_internal_runtime_binary(
            &runtime,
            std::path::Path::new("bin/python3"),
        )
        .expect("relocatable fixture must contain its Python executable");
        let output = Command::new(runtime.join("bin/python3"))
            .env_remove("PYTHONEXECUTABLE")
            .env_remove("__PYVENV_LAUNCHER__")
            .args([
                "-I",
                "-B",
                "-c",
                "import sys; print('.'.join(map(str, sys.version_info[:3])))",
            ])
            .output()
            .expect("execute the owned relocatable interpreter");
        assert!(
            output.status.success(),
            "Python identity probe failed: {output:?}"
        );
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "3.13.7");
        ("3.13.7".to_owned(), "3.13".to_owned(), runtime)
    };
    #[cfg(not(target_os = "macos"))]
    let (version, major_minor, runtime) = {
        let python = crate::core::privilege::root_controlled_program_path("python3").unwrap();
        const PYTHON_IDENTITY: &str = r"
import json, os, sys
image = sys.executable
assert os.path.isabs(image)
print(json.dumps(('.'.join(map(str, sys.version_info[:3])),
              '.'.join(map(str, sys.version_info[:2])),
              os.path.realpath(image))))
";
        let output = Command::new(&python)
            .env_remove("PYTHONEXECUTABLE")
            .env_remove("__PYVENV_LAUNCHER__")
            .args(["-I", "-B", "-c", PYTHON_IDENTITY])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "Python identity probe failed: {output:?}"
        );
        let (version, major_minor, image): (String, String, PathBuf) =
            serde_json::from_slice(&output.stdout).unwrap();
        assert!(image.is_absolute() && fs::symlink_metadata(&image).unwrap().is_file());
        let runtime = data.join("versions/python").join(&version);
        let bin = runtime.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::copy(&image, bin.join("python3")).unwrap();
        (version, major_minor, runtime)
    };
    let bin = runtime.join("bin");
    let venv = owner.path().join(".venv");
    // Bind stock venv construction to the owned interpreter path.
    const CREATE_VENV: &str = "import sys,venv\nsys._base_executable=sys.argv[1]\nvenv.EnvBuilder(with_pip=False,symlinks=True).create(sys.argv[2])\n";
    let status = Command::new(bin.join("python3"))
        .env_remove("PYTHONEXECUTABLE")
        .env_remove("__PYVENV_LAUNCHER__")
        .args(["-B", "-c", CREATE_VENV])
        .arg(bin.join("python3"))
        .arg(&venv)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "owned Python must create the no-download virtualenv"
    );
    let venv_config = venv.join("pyvenv.cfg");
    let original_config = fs::read_to_string(&venv_config).unwrap();
    let expected_base = bin.canonicalize().unwrap();
    let actual_base = validate_venv_python(&venv, Some(&bin));
    assert_eq!(
        actual_base.as_ref().ok(),
        Some(&expected_base),
        "owned venv base mismatch with config {original_config:?}: {actual_base:#?}"
    );
    let external_base = owner.path().join("external-base");
    fs::create_dir(&external_base).unwrap();
    let wrong_config = original_config
        .lines()
        .map(|line| {
            if line.starts_with("home =") {
                format!("home = {}", external_base.display())
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&venv_config, wrong_config).unwrap();
    let error = validate_venv_python(&venv, Some(&bin))
        .expect_err("external framework base cannot stand in for the selected owned base");
    assert!(format!("{error:#}").contains("differs from the selected reviewed Python"));
    fs::write(&venv_config, &original_config).unwrap();
    let packages = venv.join(format!("lib/python{major_minor}/site-packages"));
    fs::create_dir_all(&packages).unwrap();
    fs::write(
        packages.join("omg_local_venv_probe.py"),
        "VALUE = 'local-package'\n",
    )
    .unwrap();
    fs::write(owner.path().join(".python-version"), &version).unwrap();
    let observed = owner.path().join("prefix-and-package");
    let program = format!(
        r"
import os, pathlib, sys
assert sys.dont_write_bytecode, 'fixture execution must not modify the reviewed Python tree'
try:
    import omg_local_venv_probe
except ImportError:
    print('venv import failed', sys.executable, sys._base_executable,
          sys.prefix, sys.path, os.getenv('PYTHONEXECUTABLE'),
          os.getenv('__PYVENV_LAUNCHER__'), file=sys.stderr)
    raise
pathlib.Path({}).write_text(sys.prefix + '|' + omg_local_venv_probe.VALUE)
",
        serde_json::to_string(&observed).unwrap(),
    );
    let path = format!("{}:/usr/bin:/bin", bin.display());
    temp_env::with_vars(
        [
            ("PATH", Some(std::ffi::OsStr::new(&path))),
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
            ("PYTHONEXECUTABLE", None),
            ("__PYVENV_LAUNCHER__", None),
        ],
        || {
            // Keep the original full-content authority so every execution
            // must leave the reviewed base tree unchanged, including caches.
            let base_admission =
                crate::runtimes::security::fixture_prepare("python", &version, &runtime, &runtime)
                    .unwrap();
            execute_process_in(
                "python3",
                &["-B".into(), "-c".into(), program.clone()],
                &[],
                None,
                owner.path(),
                owner.path(),
                owner.path(),
            )
            .expect("virtualenv task must run with its reviewed Python");
            assert_eq!(
                fs::read_to_string(&observed).unwrap(),
                format!("{}|local-package", venv.display())
            );
            base_admission
                .verify_before_execution()
                .expect("venv task must not change the reviewed base Python tree");
            use std::os::unix::{
                fs::{PermissionsExt as _, symlink},
                process::CommandExt as _,
            };
            let replaced = owner.path().join("replaced-venv-entry");
            let replacement = owner.path().join("replacement-python");
            fs::write(
                &replacement,
                format!("#!/bin/sh\nprintf replaced > '{}'\n", replaced.display()),
            )
            .unwrap();
            fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755)).unwrap();
            for copied in [false, true] {
                let entry = venv.join("bin/python3");
                fs::remove_file(&entry).unwrap();
                if copied {
                    fs::copy(bin.join("python3"), &entry).unwrap();
                } else {
                    symlink(bin.join("python3"), &entry).unwrap();
                }
                let mut command = Command::new("python3");
                command
                    .current_dir(owner.path())
                    .env("PATH", venv.join("bin"));
                let (kernel, argv0, admission) = admitted_runtime_for_command(
                    &command,
                    &[("python".into(), bin.clone())],
                    Some(&venv),
                    None,
                )
                .unwrap()
                .unwrap();
                assert_eq!(kernel, bin.join("python3").canonicalize().unwrap());
                fs::remove_file(&entry).unwrap();
                symlink(&replacement, &entry).unwrap();
                admission.verify_before_execution().unwrap();
                let status = Command::new(kernel)
                    .arg0(argv0.unwrap())
                    .args(["-B", "-c", &program])
                    .status()
                    .unwrap();
                assert!(status.success());
                base_admission
                    .verify_before_execution()
                    .expect("retargeted venv execution must not change the reviewed base tree");
                assert!(
                    !replaced.exists(),
                    "replaced virtualenv entry executed after admission"
                );
                assert_eq!(
                    fs::read_to_string(&observed).unwrap(),
                    format!("{}|local-package", venv.display())
                );
            }
        },
    );
}

#[cfg(unix)]
#[test]
fn virtualenv_binding_accepts_the_same_base_symlink_or_copy_and_rejects_changes() {
    let owner = tempfile::tempdir().unwrap();
    let base = owner.path().join("base/bin");
    let venv = owner.path().join(".venv");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    let original = base.join("python3");
    let interpreter = venv.join("bin/python3");
    std::fs::write(&original, b"same controlled Python implementation").unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        format!("home = {}\n", base.display()),
    )
    .unwrap();
    std::os::unix::fs::symlink(&original, &interpreter).unwrap();
    assert_eq!(
        validate_venv_python(&venv, Some(&base)).unwrap(),
        base.canonicalize().unwrap()
    );
    std::fs::remove_file(&interpreter).unwrap();
    std::fs::copy(&original, &interpreter).unwrap();
    assert_eq!(
        validate_venv_python(&venv, Some(&base)).unwrap(),
        base.canonicalize().unwrap()
    );
    std::fs::write(&interpreter, b"different unreviewed Python").unwrap();
    assert!(validate_venv_python(&venv, Some(&base)).is_err());
}

#[cfg(unix)]
#[test]
fn automatic_venv_cannot_replace_the_reviewed_python_interpreter() {
    const NAME: &str =
        "core::task_runner::tests::automatic_venv_cannot_replace_the_reviewed_python_interpreter";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    let project = tempfile::tempdir().unwrap();
    let data = project.path().join("data");
    let runtime = data.join("versions/python/3.12.0");
    std::fs::create_dir_all(runtime.join("bin")).unwrap();
    std::fs::write(runtime.join("bin/python3"), b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(
        runtime.join("bin/python3"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    crate::runtimes::security::fixture_prepare("python", "3.12.0", &runtime, &runtime).unwrap();
    let venv = project.path().join(".venv");
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    let marker = project.path().join("unreviewed-python-executed");
    std::fs::write(
        venv.join("bin/python3"),
        format!("#!/bin/sh\nprintf executed > '{}'\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(
        venv.join("bin/python3"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        "home = /unreviewed/python/bin\nversion = 3.11.0\n",
    )
    .unwrap();
    std::fs::write(project.path().join(".python-version"), "3.12.0\n").unwrap();
    let result = temp_env::with_vars(
        [
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
        ],
        || {
            execute_process_in(
                "python3",
                &[],
                &[],
                None,
                project.path(),
                project.path(),
                project.path(),
            )
        },
    );
    assert!(
        !marker.exists(),
        "automatic virtualenv executed a different unreviewed Python"
    );
    assert!(
        result.is_err(),
        "mismatched virtualenv base must require recreation or review"
    );
}

#[cfg(unix)]
#[test]
fn missing_manager_cannot_bootstrap_through_unreviewed_corepack() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("corepack");
    let marker = directory.path().join("unreviewed-corepack-executed");
    std::fs::write(
        &binary,
        format!("#!/bin/sh\nprintf executed > '{}'\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new("pnpm");
    command
        .current_dir(directory.path())
        .env("PATH", directory.path());
    let result = ensure_js_package_manager(&mut command);
    let error = result.expect_err("unreviewed corepack must not install a package manager");
    assert!(!marker.exists());
    std::os::unix::fs::symlink(&binary, directory.path().join("pnpm")).unwrap();
    command.env("COREPACK_ENABLE_NETWORK", "1");
    ensure_js_package_manager(&mut command).unwrap();
    assert_eq!(
        command_environment(&command).unwrap()["COREPACK_ENABLE_NETWORK"],
        "0"
    );
    assert!(
        error.to_string().contains("omg tool install pnpm"),
        "bootstrap must direct users through reviewed npm installation: {error:#}"
    );
}

#[cfg(unix)]
#[test]
fn runtime_version_probe_refuses_to_execute_without_advisory_authority() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("node");
    let marker = directory.path().join("executed-unreviewed-runtime");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\nprintf executed > '{}'\nprintf 'v24.22.3\\n'\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let satisfied = temp_env::with_var("PATH", Some(directory.path()), || {
        system_runtime_satisfies("node", "24.22.3")
    });
    assert!(
        !marker.exists(),
        "unreviewed runtime executed during automatic version discovery"
    );
    assert!(
        !satisfied,
        "unreviewed runtime was admitted by a version string"
    );
}

#[cfg(unix)]
#[test]
fn reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing() {
    const NAME: &str = "core::task_runner::tests::reviewed_path_runtime_satisfies_its_pin_and_content_changes_refuse_probing";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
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
            assert!(system_runtime_satisfies("node", "24.22.3"));
            assert!(system_runtime_satisfies("node", "latest"));
            assert_eq!(ensure_node_runtime("v24.22.3").unwrap(), "24.22.3");
            assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
            assert!(!system_runtime_satisfies("node", "24.22.4"));
            std::fs::remove_file(&marker).unwrap();
            std::fs::write(
                &executable,
                format!(
                    "#!/bin/sh\nprintf changed > '{}'\nprintf 'v24.22.3\\n'\n",
                    marker.display()
                ),
            )
            .unwrap();
            assert!(!system_runtime_satisfies("node", "24.22.3"));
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
                assert!(!system_runtime_satisfies("node", "24.22.3"));
                assert!(!marker.exists());
            }
        },
    );
}

#[cfg(unix)]
#[test]
fn task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin() {
    const NAME: &str = "core::task_runner::tests::task_executes_only_the_reviewed_virtualenv_base_with_or_without_a_project_pin";
    if crate::core::testing::run_isolated_test(NAME) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    for pinned in [false, true] {
        let owner = tempfile::tempdir().unwrap();
        let data = owner.path().join("data");
        let config = owner.path().join("config");
        let runtime = data.join("versions/python/3.12.0");
        let base = runtime.join("bin");
        let venv = owner.path().join(".venv");
        let marker = owner.path().join("reviewed-python-executed");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir(&config).unwrap();
        std::fs::create_dir_all(venv.join("bin")).unwrap();
        let executable = base.join("python3.12");
        std::fs::write(
            &executable,
            format!("#!/bin/sh\nprintf reviewed > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("python3.12", base.join("python3")).unwrap();
        std::os::unix::fs::symlink(&executable, venv.join("bin/python3")).unwrap();
        std::fs::write(
            venv.join("pyvenv.cfg"),
            format!("home = {}\n", base.display()),
        )
        .unwrap();
        if pinned {
            std::fs::write(owner.path().join(".python-version"), "3.12.0\n").unwrap();
        }
        temp_env::with_vars(
            [
                ("PATH", Some(base.as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("0"))),
            ],
            || {
                drop(
                    crate::runtimes::security::fixture_prepare(
                        "python", "3.12.0", &runtime, &runtime,
                    )
                    .unwrap(),
                );
                execute_process_in(
                    "python3",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .unwrap();
                assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
                std::fs::remove_file(&marker).unwrap();
                std::fs::remove_file(venv.join("bin/python3")).unwrap();
                std::fs::copy(&executable, venv.join("bin/python3")).unwrap();
                execute_process_in(
                    "python3",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .unwrap();
                assert_eq!(std::fs::read(&marker).unwrap(), b"reviewed");
                std::fs::remove_file(&marker).unwrap();
                let metadata = venv.join("pyvenv.cfg");
                let original_metadata = std::fs::read(&metadata).unwrap();
                std::fs::remove_file(&metadata).unwrap();
                let error = execute_process_in(
                    "python3",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("a reviewed interpreter cannot replace missing venv metadata");
                assert!(
                    format!("{error:#}").contains("Virtualenv has no base interpreter metadata"),
                    "pinned={pinned}: {error:#}"
                );
                assert!(
                    !marker.exists(),
                    "virtualenv without base metadata executed Python"
                );
                assert!(!metadata.exists(), "refusal must not invent venv metadata");
                std::fs::write(&metadata, original_metadata).unwrap();
                let error = execute_process_in(
                    "omg-missing-reviewed-task-fixture",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("a missing command must fail after runtime checks");
                assert!(format!("{error:#}").contains("Failed to execute"));
                assert!(
                    !marker.exists(),
                    "the failed command unexpectedly ran Python"
                );
                if !pinned {
                    let _mutation = crate::runtimes::common::try_lock_runtime_file(
                        &data.join("versions/python"),
                        ".mutation.lock",
                    )
                    .unwrap();
                    let error = execute_process_in(
                        "python3",
                        &[],
                        &[],
                        None,
                        owner.path(),
                        owner.path(),
                        owner.path(),
                    )
                    .expect_err("an implicit virtualenv must respect the base mutation lease");
                    assert!(format!("{error:#}").contains("runtime mutation or active use"));
                    assert!(!marker.exists(), "locked runtime unexpectedly executed");
                }
                let external = owner.path().join("external-python");
                std::fs::copy(&executable, &external).unwrap();
                let alias = base.join("python3");
                std::fs::remove_file(&alias).unwrap();
                std::os::unix::fs::symlink(&external, &alias).unwrap();
                let mut command = Command::new("python3");
                command
                    .current_dir(owner.path())
                    .env("PATH", venv.join("bin"));
                let selected = if pinned {
                    vec![("python".to_owned(), base.clone())]
                } else {
                    vec![]
                };
                let error = admitted_runtime_for_command(&command, &selected, Some(&venv), None)
                    .expect_err("same-byte external base alias cannot become a pinned kernel");
                assert!(
                    format!("{error:#}").contains("escapes its reviewed runtime"),
                    "{error:#}"
                );
                execute_process_in(
                    "python3",
                    &[],
                    &[],
                    None,
                    owner.path(),
                    owner.path(),
                    owner.path(),
                )
                .expect_err("live full-tree authority must also refuse the escaping alias");
                assert!(!marker.exists(), "escaping base alias executed Python");
                std::fs::remove_file(&alias).unwrap();
                std::os::unix::fs::symlink("python3.12", &alias).unwrap();
            },
        );
    }
}

use super::*;
use std::fs;
use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn completion_refuses_fifo_project_config_without_blocking() -> Result<()> {
    completion_fifo_contract(
        "core::task_runner::tests::completion_refuses_fifo_project_config_without_blocking",
        ".omg.toml",
    )
}

#[cfg(unix)]
#[test]
fn completion_refuses_fifo_package_manifest_without_blocking() -> Result<()> {
    completion_fifo_contract(
        "core::task_runner::tests::completion_refuses_fifo_package_manifest_without_blocking",
        "package.json",
    )
}

#[cfg(unix)]
fn completion_fifo_contract(name: &str, filename: &str) -> Result<()> {
    const CHILD: &str = "OMG_COMPLETION_FIFO_CONTRACT";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        let error = tokio::runtime::Runtime::new()?
            .block_on(crate::cli::commands::complete(
                "bash",
                "",
                "run",
                Some("omg run "),
            ))
            .expect_err("completion must reject a FIFO without waiting for a writer");
        anyhow::ensure!(format!("{error:#}").contains("regular file"), "{error:#}");
        println!("COMPLETION_FIFO_CONTRACT_COMPLETED {name}");
        return Ok(());
    }
    let project = TempDir::new()?;
    nix::unistd::mkfifo(
        &project.path().join(filename),
        nix::sys::stat::Mode::S_IRUSR,
    )?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .current_dir(project.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let timed_out = loop {
        if child.try_wait()?.is_some() {
            break false;
        }
        if std::time::Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    if timed_out {
        child.kill()?;
    }
    let output = child.wait_with_output()?;
    anyhow::ensure!(
        !timed_out,
        "completion blocked on {filename}; isolated child killed and reaped"
    );
    let stdout = String::from_utf8(output.stdout)?;
    anyhow::ensure!(
        output.status.success(),
        "completion child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        stdout.contains(&format!("COMPLETION_FIFO_CONTRACT_COMPLETED {name}"))
            && stdout.contains("1 passed; 0 failed; 0 ignored"),
        "completion child did not execute: {stdout}"
    );
    println!("{stdout}");
    project.close()?;
    Ok(())
}

#[test]
fn task_discovery_refuses_oversized_project_files() -> Result<()> {
    for filename in [".omg.toml", "package.json"] {
        let project = TempDir::new()?;
        let content = if filename == ".omg.toml" {
            format!("#{}\n[scripts]\nbuild='node'\n", "x".repeat(1024 * 1024))
        } else {
            format!(
                r#"{{"scripts":{{"build":"echo build"}},"padding":"{}"}}"#,
                "x".repeat(1024 * 1024)
            )
        };
        fs::write(project.path().join(filename), content)?;
        let result =
            TaskDetector::new(project.path().to_path_buf()).and_then(|detector| detector.detect());
        let error = result.expect_err("task discovery must refuse files larger than 1MiB");
        anyhow::ensure!(format!("{error:#}").contains("exceeds"), "{error:#}");
        project.close()?;
    }
    Ok(())
}

#[test]
fn task_discovery_accepts_regular_file_at_size_limit() -> Result<()> {
    let project = TempDir::new()?;
    let suffix = "\n[scripts]\nbuild='node'\n";
    let content = format!("#{}{}", "x".repeat(1024 * 1024 - 1 - suffix.len()), suffix);
    assert_eq!(content.len(), 1024 * 1024);
    fs::write(project.path().join(".omg.toml"), content)?;
    fs::write(
        project.path().join("package.json"),
        r#"{"scripts":{"build":"echo build"}}"#,
    )?;
    let tasks = TaskDetector::new(project.path().to_path_buf())?.detect()?;
    assert!(
        tasks
            .iter()
            .any(|task| task.name == "build" && task.command == "npm")
    );
    project.close()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn task_discovery_preserves_regular_file_symlink_compatibility() -> Result<()> {
    let project = TempDir::new()?;
    fs::write(
        project.path().join("shared.json"),
        r#"{"scripts":{"build":"echo build"}}"#,
    )?;
    std::os::unix::fs::symlink("shared.json", project.path().join("package.json"))?;
    let tasks = TaskDetector::new(project.path().to_path_buf())?.detect()?;
    assert!(
        tasks
            .iter()
            .any(|task| task.name == "build" && task.command == "npm")
    );
    project.close()?;
    Ok(())
}

#[test]
fn task_names_accept_discovered_node_and_mise_colons() {
    assert!(validate_task_name("build:prod").is_ok());
}

#[test]
fn task_names_reject_shell_metacharacters() {
    assert!(validate_task_name("build;touch /tmp/unsafe").is_err());
}

#[test]
fn executable_commands_allow_relative_path_tools() {
    // Regression: package-name validation rejected `./gradlew`, which this
    // runner itself detects and generates for Gradle projects.
    assert!(validate_executable_command("./gradlew").is_ok());
    assert!(validate_executable_command("./mvnw").is_ok());
    assert!(validate_executable_command("node").is_ok());
    assert!(validate_executable_command("").is_err());
    assert!(validate_executable_command("bad\u{0}cmd").is_err());
    assert!(validate_executable_command("cmd\n").is_err());
}

#[cfg(unix)]
#[test]
fn rustup_proxy_detection_compares_executable_identity() {
    let directory = TempDir::new().unwrap();
    let rustup = directory.path().join("rustup");
    let proxy = directory.path().join("rustc");
    let distro_rustc = directory.path().join("distro-rustc");
    fs::write(&rustup, "rustup").unwrap();
    fs::write(&distro_rustc, "rustc").unwrap();
    std::os::unix::fs::symlink(&rustup, &proxy).unwrap();

    assert!(same_executable_file(&rustup, &proxy));
    assert!(!same_executable_file(&rustup, &distro_rustc));
}

#[test]
fn runtime_pins_require_a_matching_semver_version() {
    assert!(runtime_version_satisfies("20.11.1", "20"));
    assert!(runtime_version_satisfies("20.11.1", "^20.0.0"));
    assert!(runtime_version_satisfies("3.12.7", "3.12"));
    assert!(!runtime_version_satisfies("3.13.0", "3.12"));
    assert!(!runtime_version_satisfies("3.12.8", "3.12.7"));
    assert!(!runtime_version_satisfies("3.12.7", "3.12.7-rc.1"));
    assert!(runtime_version_satisfies("3.12.8", "^3.12.7"));
    assert!(runtime_version_satisfies("1.22.5", "1.22"));
    assert!(runtime_version_satisfies("20.11.1", "lts"));
    assert!(runtime_version_satisfies("20.11.1", "lts/iron"));
    assert!(runtime_version_satisfies("1.2.3", "latest"));
    assert!(!runtime_version_satisfies("18.20.0", "20"));
    assert!(!runtime_version_satisfies("20.11.1", "not-a-version"));
}

#[test]
fn package_manager_metadata_is_restricted_to_known_executables() {
    assert_eq!(parse_package_manager_name("pnpm@9.15.0").unwrap(), "pnpm");
    assert_eq!(parse_package_manager_name("bun").unwrap(), "bun");
    for invalid in ["./repo-script", "unknown@1.0.0", "npm@", ""] {
        assert!(
            parse_package_manager_name(invalid).is_err(),
            "unsafe packageManager unexpectedly accepted: {invalid:?}"
        );
    }

    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("package.json"),
        r#"{"packageManager":"./repo-script","scripts":{}}"#,
    )
    .unwrap();
    let error = detect_js_package_manager(project.path())
        .expect_err("repo-controlled executable path must fail");
    assert!(error.to_string().contains("Unsupported packageManager"));
}

#[test]
fn package_json_without_manager_metadata_defaults_to_npm() {
    let project = TempDir::new().unwrap();
    fs::write(project.path().join("package.json"), r#"{"scripts":{}}"#).unwrap();

    assert_eq!(
        detect_js_package_manager(project.path())
            .unwrap()
            .as_deref(),
        Some("npm")
    );
    assert_eq!(
        detect_js_runtime(project.path()).unwrap(),
        Some(("node".to_string(), "lts".to_string()))
    );
}

#[test]
fn parallel_task_setup_has_one_process_wide_owner() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let barrier = Arc::new(Barrier::new(4));
    let active = Arc::new(AtomicUsize::new(0));
    let violations = Arc::new(AtomicUsize::new(0));
    let threads = (0..4)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let active = Arc::clone(&active);
            let violations = Arc::clone(&violations);
            std::thread::spawn(move || {
                barrier.wait();
                let _guard = lock_task_setup();
                if active.fetch_add(1, Ordering::SeqCst) != 0 {
                    violations.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                active.fetch_sub(1, Ordering::SeqCst);
            })
        })
        .collect::<Vec<_>>();

    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(violations.load(Ordering::SeqCst), 0);
}

#[test]
fn watch_filter_ignores_common_generated_trees_only() {
    for generated in [
        "target/debug/app",
        "node_modules/pkg/index.js",
        ".git/index",
        "dist/app.js",
        "build/output",
        "out/index.html",
        ".next/cache/item",
        "coverage/report.html",
        "__pycache__/module.pyc",
    ] {
        assert!(
            is_ignored_watch_path(Path::new(generated)),
            "generated path was not ignored: {generated}"
        );
    }
    assert!(!is_ignored_watch_path(Path::new("src/build.rs")));
    assert!(!is_ignored_watch_path(Path::new("tests/output.rs")));
}

#[test]
fn watch_filters_task_reads_but_preserves_writes_renames_and_rescans() {
    use notify::Event;
    use notify::event::{AccessKind, AccessMode, EventKind, Flag, ModifyKind, RenameMode};

    let root = Path::new("build/project");
    let source = root.join("src/main.rs");
    let access = |kind| Event::new(EventKind::Access(kind)).add_path(source.clone());
    for read in [
        AccessKind::Open(AccessMode::Any),
        AccessKind::Read,
        AccessKind::Close(AccessMode::Read),
    ] {
        assert!(!modes::should_rerun(root, &access(read)));
    }
    let write = access(AccessKind::Close(AccessMode::Write));
    assert!(modes::should_rerun(root, &write));
    let rename = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
        .add_path(root.join("target/main.rs"));
    assert!(!modes::should_rerun(root, &rename));
    assert!(modes::should_rerun(
        root,
        &rename.clone().set_flag(Flag::Rescan)
    ));
    assert!(modes::should_rerun(root, &rename.add_path(source)));
}

#[test]
fn watch_events_coalesce_bursts_arriving_during_a_slow_run() {
    let (sender, receiver) = std::sync::mpsc::channel();
    sender.send(()).unwrap();
    let mut sender_during_run = Some(sender);
    let mut runs = 0;

    process_watch_events(&receiver, std::time::Duration::from_millis(1), || {
        runs += 1;
        if runs == 1 {
            let sender = sender_during_run.take().unwrap();
            for _ in 0..8 {
                sender.send(()).unwrap();
            }
            drop(sender);
        }
    });

    assert_eq!(runs, 2, "events during one run require one follow-up run");
}

#[test]
fn watch_event_burst_before_a_run_is_debounced_once() {
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..8 {
        sender.send(()).unwrap();
    }
    drop(sender);
    let mut runs = 0;

    process_watch_events(&receiver, std::time::Duration::from_millis(1), || runs += 1);

    assert_eq!(runs, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn single_parallel_task_work_uses_a_blocking_worker() {
    let reactor_thread = std::thread::current().id();
    let worker_thread = run_on_blocking_worker(|| Ok(std::thread::current().id()))
        .await
        .unwrap();

    assert_ne!(worker_thread, reactor_thread);
}

#[test]
fn parallel_task_names_reject_empty_entries() {
    let error =
        parse_parallel_task_names("build,,test").expect_err("empty parallel task must be rejected");
    assert!(error.to_string().contains("must not be empty"));
}

#[test]
fn parallel_task_names_reject_invalid_entries_before_spawning() {
    let error = parse_parallel_task_names("build, --bad").unwrap_err();
    assert!(error.to_string().contains("Invalid task name: --bad"));
}

#[test]
fn parallel_task_names_are_bounded() {
    let tasks = (0..=MAX_PARALLEL_TASKS)
        .map(|index| format!("task-{index}"))
        .collect::<Vec<_>>()
        .join(",");

    let error = parse_parallel_task_names(&tasks)
        .expect_err("unbounded parallel task fan-out must be rejected");
    assert!(error.to_string().contains("At most 16"));
}

#[test]
fn test_ecosystem_priority() {
    assert!(Ecosystem::Rust.priority() > Ecosystem::Node.priority());
    assert!(Ecosystem::Node.priority() > Ecosystem::Python.priority());
    assert!(Ecosystem::Python.priority() > Ecosystem::Make.priority());
}

#[test]
fn test_config_loading() {
    let temp = TempDir::new().unwrap();
    let config_content = r#"[scripts]
test = "rust"
build = "node"
"#;
    fs::write(temp.path().join(".omg.toml"), config_content).unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    assert_eq!(detector.config.scripts.get("test").unwrap(), "rust");
    assert_eq!(detector.config.scripts.get("build").unwrap(), "node");
}

#[test]
fn task_sources_use_the_detected_manifest_name() -> Result<()> {
    let temp = TempDir::new()?;
    fs::write(temp.path().join("build.gradle.kts"), "")?;
    fs::write(temp.path().join("Taskfile.yaml"), "")?;
    let detector = TaskDetector::new(temp.path().to_path_buf())?;
    assert_eq!(
        detector.resolve("build", Some("java"), false)?[0].source,
        "build.gradle.kts"
    );
    assert_eq!(
        detector.resolve("list", Some("task"), false)?[0].source,
        "Taskfile.yaml"
    );
    Ok(())
}

#[test]
fn package_install_script_does_not_collide_with_synthetic_install_task() {
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts":{"install":"node setup.js"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let install_tasks = detector
        .detect()
        .unwrap()
        .into_iter()
        .filter(|task| task.name == "install")
        .collect::<Vec<_>>();

    assert_eq!(install_tasks.len(), 1);
    assert_eq!(install_tasks[0].command, "npm");
    assert_eq!(install_tasks[0].args, ["run", "install"]);
}

#[test]
fn composer_discovers_command_lists_and_rejects_invalid_steps() -> Result<()> {
    let temp = TempDir::new()?;
    let manifest = temp.path().join("composer.json");
    fs::write(&manifest, r#"{"scripts":{"check":["@lint","@test"]}}"#)?;
    let detector = TaskDetector::new(temp.path().to_path_buf())?;
    let tasks = detector.resolve("check", Some("composer"), false)?;
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].args, ["run-script", "check"]);
    fs::write(&manifest, r#"{"scripts":{"check":["@lint",false]}}"#)?;
    assert!(detector.detect().is_err());
    Ok(())
}

#[test]
fn test_resolve_priority() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Rust);
}

#[test]
fn test_resolve_using_override() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    // npm-backed package.json tasks belong to the Node ecosystem.
    let matches = detector.resolve("test", Some("node"), false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Node);
}

#[test]
fn test_resolve_all() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, true).unwrap();
    assert_eq!(matches.len(), 2);
}

#[test]
fn test_resolve_config_override() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
    fs::write(
        temp.path().join("package.json"),
        r#"{"scripts": {"test": "echo node"}}"#,
    )
    .unwrap();
    fs::write(temp.path().join(".omg.toml"), "[scripts]\ntest = \"node\"").unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let matches = detector.resolve("test", None, false).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].ecosystem, Ecosystem::Node);
}

#[test]
fn corrupt_project_config_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join(".omg.toml"), "scripts = [").unwrap();

    match TaskDetector::new(temp.path().to_path_buf()) {
        Ok(_) => panic!("corrupt .omg.toml must fail"),
        Err(error) => assert!(error.to_string().contains("Failed to parse")),
    }
}

#[test]
fn missing_task_manifests_are_empty() {
    let temp = TempDir::new().unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let tasks = detector.detect().unwrap();
    assert!(tasks.is_empty());
}

#[cfg(unix)]
#[test]
fn unreadable_package_json_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::task_runner::tests::unreadable_package_json_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("package.json");
    fs::write(&path, r#"{"scripts": {"test": "echo"}}"#).unwrap();
    let original = fs::metadata(&path).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&path).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=core::task_runner::tests::unreadable_package_json_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let result = detector.detect();
    fs::set_permissions(&path, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable package.json must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn invalid_package_json_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("package.json"), "not json").unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let error = detector.detect().unwrap_err();
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn invalid_pyproject_toml_fails_closed() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("pyproject.toml"), "tool = [").unwrap();
    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let error = detector.detect().unwrap_err();
    assert!(
        error.to_string().contains("Failed to parse"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn resolve_nvm_alias_missing_is_none() {
    let temp = TempDir::new().unwrap();
    assert!(resolve_nvm_alias(temp.path(), "lts").unwrap().is_none());
}

#[test]
fn resolve_nvm_alias_follows_a_chain_to_its_version() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("alias/lts")).unwrap();
    fs::write(temp.path().join("alias/default"), "lts/jod\n").unwrap();
    fs::write(temp.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    assert_eq!(
        resolve_nvm_alias(temp.path(), "default").unwrap(),
        Some("v22.14.0".to_string())
    );
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_ignores_comments_and_blank_lines() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(
        temp.path().join("alias/default"),
        "# selected version\n\n  v22.14.0 # local pin\n",
    )
    .unwrap();
    assert_eq!(
        resolve_nvm_alias(temp.path(), "default").unwrap(),
        Some("v22.14.0".to_string())
    );
    fs::write(temp.path().join("alias/default"), "# no pin\n\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").unwrap().is_none());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_lts_directory_resolves_the_default_lts_alias() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("alias/lts")).unwrap();
    // nvm stores '*' as a literal alias filename on Unix, not a glob.
    fs::write(temp.path().join("alias/lts/*"), "lts/jod\n").unwrap();
    fs::write(temp.path().join("alias/lts/jod"), "v22.14.0\n").unwrap();
    for requested in ["lts", "lts/*"] {
        assert_eq!(
            resolve_nvm_alias(temp.path(), requested).unwrap(),
            Some("v22.14.0".to_string())
        );
    }
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_rejects_cycles() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(temp.path().join("alias/first"), "second\n").unwrap();
    fs::write(temp.path().join("alias/second"), "first\n").unwrap();
    let error = resolve_nvm_alias(temp.path(), "first").unwrap_err();
    assert!(error.to_string().contains("cycle"), "{error:#}");
    temp.close().unwrap();
}

#[test]
fn resolve_nvm_alias_rejects_parent_traversal() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    fs::write(temp.path().join("outside"), "v22.14.0\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "../outside").is_err());
    fs::write(temp.path().join("alias/default"), "../outside\n").unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").is_err());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_rejects_symlinks_outside_its_alias_directory() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("alias")).unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, "v22.14.0\n").unwrap();
    std::os::unix::fs::symlink(&outside, temp.path().join("alias/default")).unwrap();
    assert!(resolve_nvm_alias(temp.path(), "default").is_err());
    temp.close().unwrap();
}

#[cfg(unix)]
#[test]
fn resolve_nvm_alias_unreadable_fails_closed() {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::task_runner::tests::resolve_nvm_alias_unreadable_fails_closed",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let temp = TempDir::new().unwrap();
    let alias_dir = temp.path().join("alias");
    fs::create_dir(&alias_dir).unwrap();
    let alias = alias_dir.join("lts");
    fs::write(&alias, "20.11.1\n").unwrap();
    let original = fs::metadata(&alias).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_to_string(&alias).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=core::task_runner::tests::resolve_nvm_alias_unreadable_fails_closed uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = resolve_nvm_alias(temp.path(), "lts");
    fs::set_permissions(&alias, original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable nvm alias must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn detect_js_package_manager_recognizes_text_bun_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"dev":"bun run index.ts"}}"#,
    )?;
    std::fs::write(dir.path().join("bun.lock"), "{}\n")?;
    assert_eq!(
        detect_js_package_manager(dir.path())?.as_deref(),
        Some("bun")
    );
    let detector = TaskDetector::new(dir.path().to_path_buf())?;
    let tasks = detector.detect()?;
    let dev = tasks
        .iter()
        .find(|task| task.name == "dev")
        .expect("dev task detected");
    assert_eq!(dev.command, "bun");
    assert_eq!(dev.ecosystem, Ecosystem::Bun);
    Ok(())
}

#[test]
fn pipfile_toml_parses_quoted_scripts_and_fails_closed_on_malformed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join("Pipfile"),
        "[scripts]\n\"run-tests\" = \"pytest -q\"\nlint = \"ruff check .\"\n",
    )?;
    let detector = TaskDetector::new(dir.path().to_path_buf())?;
    let tasks = detector.detect()?;
    let mut names: Vec<&str> = tasks
        .iter()
        .filter(|task| task.source == "Pipfile")
        .map(|task| task.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["lint", "run-tests"]);

    std::fs::write(dir.path().join("Pipfile"), "[scripts\nbroken = [")?;
    let err = detector
        .detect()
        .expect_err("malformed Pipfile must fail closed");
    assert!(err.to_string().contains("Failed to parse"));
    Ok(())
}

#[test]
fn run_task_watch_fails_fast_on_invalid_task_name() {
    let err = run_task_watch("--bad-name", &[]).expect_err("invalid task name must fail fast");
    assert!(err.to_string().contains("Invalid task name"));
}

#[test]
fn watch_filter_ignores_python_virtualenvs() {
    assert!(is_ignored_watch_path(Path::new(
        ".venv/lib/python3.12/site.py"
    )));
    assert!(is_ignored_watch_path(Path::new("venv/bin/python")));
}
