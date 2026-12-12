//! Package validation, opt-in exceptions and the per-installation policy receipt.

use super::{binaries::tool_binary_hashes, gem};
use anyhow::{Context, Result};
use std::path::Path;

pub(crate) const ALLOW_NPM_SCRIPTS_ENV: &str = "OMG_TOOL_DANGEROUSLY_ALLOW_ALL_NPM_SCRIPTS";
pub(super) const ALLOW_PIP_SDISTS_ENV: &str = "OMG_TOOL_ALLOW_PIP_SDISTS";
pub(super) const ALLOW_CARGO_UNLOCKED_ENV: &str = "OMG_TOOL_ALLOW_CARGO_UNLOCKED";
pub(super) const ALLOW_HOST_ENV: &str = "OMG_TOOL_ALLOW_HOST_ENV";
pub(crate) const ALLOW_UNVERIFIED_ENV: &str = "OMG_TOOL_ALLOW_UNVERIFIED";
pub(super) const ALLOW_GO_CGO_ENV: &str = "OMG_TOOL_ALLOW_GO_CGO";
pub(super) const ALLOW_GO_TOOLCHAIN_ENV: &str = "OMG_TOOL_ALLOW_GO_TOOLCHAIN_DOWNLOAD";

pub(crate) fn package_is_allowed(variable: &str, package: &str) -> bool {
    std::env::var(variable).is_ok_and(|value| {
        value
            .split(',')
            .map(str::trim)
            .any(|allowed| !allowed.is_empty() && allowed == package)
    })
}

pub(crate) fn host_environment_is_allowed(manager: &str, package: &str) -> bool {
    package_is_allowed(ALLOW_HOST_ENV, &format!("{manager}:{package}"))
}

pub(super) fn validate_managed_package(manager: &str, package: &str) -> Result<()> {
    crate::core::security::validate_package_name(package)?;
    let registry_name = |value: &str| {
        !value.is_empty()
            && value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_.+".contains(character))
    };
    let valid = match manager {
        "npm" => crate::core::security::npm::NpmSpec::parse(package).is_ok(),
        "gem" => gem::parse_request(package).is_ok(),
        "cargo" => crate::runtimes::cargo_tool::validate_request(package).is_ok(),
        "pip" => crate::runtimes::pip_tool::validate_request(package).is_ok(),
        "pacman" => !package.contains('/') && !package.contains('@') && registry_name(package),
        "go" => crate::runtimes::go_tool::validate_request(package).is_ok(),
        _ => false,
    };
    if !valid {
        anyhow::bail!(
            "Invalid {manager} registry package '{package}': paths, URLs, Git shorthands, and alternate sources are not accepted by omg tool"
        );
    }
    Ok(())
}

pub(crate) fn active_security_overrides(manager: &str, package: &str) -> Vec<&'static str> {
    let mut active = Vec::new();
    if manager == "npm" && package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, package) {
        active.push(ALLOW_NPM_SCRIPTS_ENV);
    }
    if manager == "pip" && package_is_allowed(ALLOW_PIP_SDISTS_ENV, package) {
        active.push(ALLOW_PIP_SDISTS_ENV);
    }
    if manager == "cargo" && package_is_allowed(ALLOW_CARGO_UNLOCKED_ENV, package) {
        active.push(ALLOW_CARGO_UNLOCKED_ENV);
    }
    if manager == "go" && package_is_allowed(ALLOW_GO_CGO_ENV, package) {
        active.push(ALLOW_GO_CGO_ENV);
    }
    if manager == "go" && package_is_allowed(ALLOW_GO_TOOLCHAIN_ENV, package) {
        active.push(ALLOW_GO_TOOLCHAIN_ENV);
    }
    if host_environment_is_allowed(manager, package) {
        active.push(ALLOW_HOST_ENV);
    }
    if package_is_allowed(ALLOW_UNVERIFIED_ENV, &format!("{manager}:{package}")) {
        active.push(ALLOW_UNVERIFIED_ENV);
    }
    active
}

pub(crate) fn write_security_receipt(
    staging_dir: &Path,
    manager: &str,
    package: &str,
) -> Result<()> {
    let host_environment = host_environment_is_allowed(manager, package);
    let unverified = package_is_allowed(ALLOW_UNVERIFIED_ENV, &format!("{manager}:{package}"));
    let npm_scripts_disabled =
        (manager == "npm").then(|| !package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, package));
    let npm_signatures_verified = (manager == "npm").then_some(!unverified);
    let pip_binary_only =
        (manager == "pip").then(|| !package_is_allowed(ALLOW_PIP_SDISTS_ENV, package));
    let cargo_locked =
        (manager == "cargo").then(|| !package_is_allowed(ALLOW_CARGO_UNLOCKED_ENV, package));
    let go_checksum_database = (manager == "go").then_some(!host_environment);
    let go_cgo_disabled = (manager == "go").then(|| !package_is_allowed(ALLOW_GO_CGO_ENV, package));
    let go_local_toolchain_only =
        (manager == "go").then(|| !package_is_allowed(ALLOW_GO_TOOLCHAIN_ENV, package));
    let executable_hashes = tool_binary_hashes(staging_dir)?;
    let receipt = serde_json::json!({
        "format_version": 1,
        "manager": manager,
        "package": package,
        "source_policy": if host_environment { "host-configured" } else { "pinned-public" },
        "active_overrides": active_security_overrides(manager, package),
        "executable_sha256": executable_hashes,
        "protections": {
            "isolated_environment": !host_environment,
            "installer_stdin_closed": true,
            "linux_no_new_privs": cfg!(target_os = "linux"),
            "npm_scripts_disabled": npm_scripts_disabled,
            "npm_signatures_verified": npm_signatures_verified,
            "pip_binary_only": pip_binary_only,
            "cargo_locked": cargo_locked,
            "go_checksum_database": go_checksum_database,
            "go_cgo_disabled": go_cgo_disabled,
            "go_local_toolchain_only": go_local_toolchain_only,
        }
    });
    let content = serde_json::to_vec_pretty(&receipt).context("Serialize tool security receipt")?;
    crate::core::safe_ops::atomic_write_file_sync(
        staging_dir.join(".omg-security-receipt.json"),
        content,
    )
    .context("Write tool security receipt")
}
