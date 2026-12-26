//! Exact RubyGems installs with a fresh OMG decision before artifact download.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

use crate::core::security::vulnerability::VulnerabilitySource;
use crate::runtimes::{
    package_manager::{ManagedRuntime, ReviewedTool},
    security::RuntimeSecurity,
    tool_artifacts,
};

pub(super) fn parse_request(request: &str) -> Result<(&str, &str)> {
    let (name, version) = request
        .split_once('@')
        .context("Use gem:NAME@EXACT_VERSION")?;
    crate::core::security::validate_package_name(name)?;
    ensure!(
        name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name.bytes().any(|b| b.is_ascii_alphabetic())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "Invalid RubyGems name"
    );
    ensure!(
        version.len() <= 128
            && version.starts_with(|c: char| c.is_ascii_digit())
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())),
        "Expected an exact canonical RubyGems version"
    );
    Ok((name, version))
}

#[derive(Deserialize, Serialize)]
struct ResolvedGem {
    name: String,
    version: String,
    platform: String,
}

struct GemReview {
    digest: String,
    runtime: Option<ManagedRuntime>,
}

impl ReviewedTool for GemReview {
    fn verify(&self, prefix: &Path) -> Result<()> {
        if let Some(runtime) = &self.runtime {
            runtime.verify()?;
        }
        ensure!(
            tool_artifacts::tree(prefix)? == self.digest,
            "Reviewed RubyGems install changed before activation"
        );
        Ok(())
    }
}

pub(super) async fn install_request(
    request: &str,
    (tools, bin): (std::path::PathBuf, std::path::PathBuf),
    source: std::sync::Arc<dyn VulnerabilitySource>,
    security: RuntimeSecurity,
) -> Result<()> {
    let (name, _) = parse_request(request)?;
    let tools_to_create = tools.clone();
    let bin_to_create = bin.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        crate::core::paths::create_private_data_directory(&tools_to_create)?;
        crate::core::paths::create_private_data_directory(&bin_to_create)?;
        Ok(())
    })
    .await
    .context("Failed to create OMG tool directories")??;
    super::install_managed_with_advisories("gem", request, name, &tools, &bin, source, security)
        .await
}

fn ruby_command(runtime: Option<&ManagedRuntime>) -> Result<std::path::PathBuf> {
    match runtime {
        Some(runtime) => runtime.command_path("ruby"),
        None => crate::core::privilege::root_controlled_program_path("ruby")
            .context("Select an OMG Ruby or install a system Ruby with RubyGems"),
    }
}

fn selected_runtime(
    tools_dir: &Path,
    security: &RuntimeSecurity,
) -> Result<Option<ManagedRuntime>> {
    let selected = tools_dir
        .parent()
        .context("Missing OMG data root")?
        .join("versions/ruby/current");
    let runtime = match std::fs::symlink_metadata(selected) {
        Ok(_) => Some(ManagedRuntime::open("ruby", tools_dir, security)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    Ok(runtime)
}

pub(super) fn install(
    request: &str,
    prefix: &Path,
    tools_dir: &Path,
    security: &RuntimeSecurity,
    source: &dyn VulnerabilitySource,
) -> Result<Box<dyn ReviewedTool>> {
    let (name, version) = parse_request(request)?;
    let admit = |packages: &[(String, String)]| {
        tool_artifacts::scoped_future(source.require_clean_gems(packages))
    };
    admit(&[(name.to_owned(), version.to_owned())])?;
    let runtime = selected_runtime(tools_dir, security)?;
    let scratch = tempfile::Builder::new()
        .prefix(".gem-artifacts-")
        .tempdir_in(prefix.parent().context("Missing gem tools directory")?)?;
    let command = |action: &str| -> Result<std::process::Command> {
        let ruby = ruby_command(runtime.as_ref())?;
        let mut cmd = super::secured_manager_command(ruby, scratch.path(), "gem", request)?;
        cmd.current_dir(scratch.path())
            .env("GEM_HOME", scratch.path().join("gem-home"))
            .env("GEM_PATH", scratch.path().join("gem-home"))
            .arg("--disable-gems")
            .arg("-e")
            .arg(include_str!("gem_install.rb"))
            .arg("--")
            .arg(action);
        Ok(cmd)
    };
    let mut resolve = command("resolve")?;
    resolve.arg(name).arg(version);
    let metadata = tool_artifacts::run(resolve, "RubyGems metadata resolution", false)?;
    let graph: Vec<ResolvedGem> =
        serde_json::from_slice(&metadata).context("Invalid RubyGems resolution metadata")?;
    ensure!(
        !graph.is_empty() && graph.len() <= 256,
        "Invalid RubyGems dependency graph size"
    );
    let mut names = BTreeSet::new();
    let mut coordinates = Vec::with_capacity(graph.len());
    for gem in &graph {
        parse_request(&format!("{}@{}", gem.name, gem.version))?;
        ensure!(
            names.insert(&gem.name)
                && !gem.platform.is_empty()
                && gem.platform.len() <= 128
                && gem
                    .platform
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "Invalid or duplicate RubyGems dependency"
        );
        coordinates.push((gem.name.clone(), gem.version.clone()));
    }
    ensure!(
        coordinates.iter().any(|(n, v)| n == name && v == version),
        "RubyGems resolver omitted the requested version"
    );
    admit(&coordinates)?;
    let mut install = command("install")?;
    install
        .arg(name)
        .arg(prefix.canonicalize()?)
        .arg(serde_json::to_string(&graph)?);
    tool_artifacts::run(install, "RubyGems verified installation", false)?;
    admit(&coordinates)?;
    super::write_security_receipt(prefix, "gem", request)?;
    Ok(Box::new(GemReview {
        digest: tool_artifacts::tree(prefix)?,
        runtime,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_gem_coordinates_only() {
        for request in [
            "rake",
            "../rake@1",
            "rake@>=1",
            "rake@1@git",
            "rake@1..2",
            "x/y@1",
        ] {
            assert!(parse_request(request).is_err(), "{request}");
        }
        assert_eq!(
            parse_request("uznex-api-doc@99.0.1").unwrap(),
            ("uznex-api-doc", "99.0.1")
        );
    }
}

#[cfg(all(test, unix))]
#[path = "gem_install_tests.rs"]
mod install_tests;
