use std::fs;
use std::path::PathBuf;
use std::process::Command;

use super::super::admission::{admitted_runtime_for_command, validate_venv_python};
use super::super::process::execute_process_in;

pub(super) fn check_prefix_and_packages() {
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

pub(super) fn check_interpreter_replacement() {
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

pub(super) fn check_reviewed_base() {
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
                let error = admitted_runtime_for_command(&command, &selected, Some(&venv))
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
