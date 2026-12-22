//! Read legacy Bun lockfiles through the installed Bun renderer.
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};

use super::{LockCoordinates, MAX_METADATA_BYTES, yarn};
use crate::runtimes::{common, security, tool_artifacts};

const BUN_LOCKB_HEADER: &[u8] = b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n";
const CONVERSION_DEADLINE: Duration = Duration::from_secs(10);

pub(super) fn has_header(bytes: &[u8]) -> bool {
    bytes.starts_with(BUN_LOCKB_HEADER) && bytes.len() > BUN_LOCKB_HEADER.len()
}

pub(super) fn parse(bytes: &[u8]) -> Result<LockCoordinates> {
    parse_with(
        bytes,
        &crate::core::paths::data_dir().join("versions/bun"),
        admit_bun,
        security::RuntimeAdmission::verify_before_execution,
    )
}

fn admit_bun(installation: &Path) -> Result<security::RuntimeAdmission> {
    security::require_selected_path("bun", installation)
}

fn parse_with<A>(
    bytes: &[u8],
    versions: &Path,
    admit: impl FnOnce(&Path) -> Result<A>,
    verify: impl FnOnce(&A) -> Result<()>,
) -> Result<LockCoordinates> {
    ensure!(has_header(bytes), "Unrecognized Bun binary lockfile header");
    ensure!(
        bytes.len() <= MAX_METADATA_BYTES,
        "Bun lockfile exceeds its size limit"
    );
    let version = common::get_current_version(versions)
        .context("Legacy bun.lockb review requires an active OMG-managed Bun")?;
    let installation = versions.join(version);
    ensure!(
        common::is_trusted_runtime_bin_dir(&installation),
        "Managed Bun root is not trusted for lockfile review"
    );
    let executable = installation.join(if cfg!(windows) { "bun.exe" } else { "bun" });
    common::require_regular_file(&executable)?;
    let admission = admit(&installation)?;

    let sandbox = tempfile::Builder::new().prefix("omg-bun-lock-").tempdir()?;
    let config = sandbox.path().join("bunfig.toml");
    std::fs::write(sandbox.path().join("bun.lockb"), bytes)?;
    std::fs::write(&config, [])?;
    let mut command = Command::new(executable);
    configure(&mut command, sandbox.path(), &config);
    verify(&admission)?;
    let rendered = tool_artifacts::run_with_timeout(
        command,
        "Bun binary lockfile review",
        CONVERSION_DEADLINE,
    )?;
    let mut coordinates = parse_rendered(&rendered)?;
    // Yarn v1 output does not preserve all Bun-specific workspace and patch data.
    coordinates.incomplete = true;
    Ok(coordinates)
}

fn configure(command: &mut Command, directory: &Path, config: &Path) {
    let mut config_arg = std::ffi::OsString::from("--config=");
    config_arg.push(config);
    command
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("USERPROFILE", directory)
        .env("XDG_CONFIG_HOME", directory)
        .env("BUN_CONFIG_NO_DOTENV", "1")
        .env("DO_NOT_TRACK", "1")
        .arg(config_arg)
        .arg("./bun.lockb");
}

fn parse_rendered(rendered: &[u8]) -> Result<LockCoordinates> {
    ensure!(
        rendered.len() <= MAX_METADATA_BYTES,
        "Bun renderer output exceeds its size limit"
    );
    let text = std::str::from_utf8(rendered)?;
    let mut lines = text.lines().take(6).map(str::trim);
    ensure!(
        lines.any(|line| line == "# yarn lockfile v1")
            && lines.any(|line| line.starts_with("# bun ./bun.lockb --hash: ")),
        "Bun did not return the expected binary lockfile projection"
    );
    // Only explicit public tarball URLs in a binary lock projection establish origin.
    Ok(yarn::parse(rendered, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_requires_binary_lockfile_format() {
        assert!(!has_header(b"#!/usr/bin/env bun\n"));
        assert!(!has_header(BUN_LOCKB_HEADER));
        assert!(has_header(&[BUN_LOCKB_HEADER, &[0]].concat()));
    }

    #[test]
    fn rendered_lockfile_requires_bun_marker_and_preserves_public_coordinates() -> Result<()> {
        let records = br#"lodash@4.17.10:
  version "4.17.10"
  resolved "https://registry.npmjs.org/lodash/-/lodash-4.17.10.tgz"
"#;
        let bare = [b"# yarn lockfile v1\n".as_slice(), records].concat();
        assert!(parse_rendered(&bare).is_err());
        let rendered = [
            b"# yarn lockfile v1\n# bun ./bun.lockb --hash: 1234\n".as_slice(),
            records,
        ]
        .concat();
        let result = parse_rendered(&rendered)?;
        assert!(
            result
                .coordinates
                .contains(&("lodash".into(), "4.17.10".into()))
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_invalid_or_oversized_input_and_configure_isolates_env() {
        assert!(parse(b"not-a-bun-lockb").is_err());

        let mut oversized = BUN_LOCKB_HEADER.to_vec();
        oversized.resize(MAX_METADATA_BYTES + 1, 0);
        assert!(parse(&oversized).is_err());

        // Valid header without an active OMG-managed Bun version fails cleanly.
        let minimal = [BUN_LOCKB_HEADER, &[0]].concat();
        assert!(parse(&minimal).is_err());

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bunfig.toml");
        let mut command = Command::new("bun");
        configure(&mut command, dir.path(), &config);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args.len(), 2);
        assert_eq!(args[1], "./bun.lockb");
        assert!(
            command
                .get_envs()
                .any(|(k, v)| k == "BUN_CONFIG_NO_DOTENV" && v == Some(std::ffi::OsStr::new("1")))
        );
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn parse_with_runs_renderer_and_admit_bun_rejects_unadmitted_install() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let versions = dir.path().join("versions/bun");
        let install = versions.join("1.0.0");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::set_permissions(&install, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&install, versions.join("current")).unwrap();
        let fake_bun = install.join("bun");
        std::fs::write(
            &fake_bun,
            b"#!/bin/sh\nprintf '# yarn lockfile v1\\n# bun ./bun.lockb --hash: 1234\\nlodash@4.17.10:\\n  version \"4.17.10\"\\n  resolved \"https://registry.npmjs.org/lodash/-/lodash-4.17.10.tgz\"\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_bun, std::fs::Permissions::from_mode(0o755)).unwrap();

        let minimal = [BUN_LOCKB_HEADER, &[0]].concat();
        // Production parse() and admit_bun() fail closed without an admission receipt.
        let prod_err = temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
            ],
            || parse(&minimal),
        );
        assert!(prod_err.is_err());
        assert!(admit_bun(&install).is_err());

        // Seam test exercises sandbox setup, timeout runner, parse_rendered, and incomplete=true.
        let result = parse_with(&minimal, &versions, |_| Ok(()), |()| Ok(())).unwrap();
        assert!(result.incomplete);
        assert!(
            result
                .coordinates
                .contains(&("lodash".into(), "4.17.10".into()))
        );

        std::fs::write(&fake_bun, b"#!/bin/sh\nexit 1\n").unwrap();
        assert!(parse_with(&minimal, &versions, |_| Ok(()), |()| Ok(())).is_err());
    }
}
