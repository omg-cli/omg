//! Review and integrity-verification snapshots for OMG-generated container recipes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::ContainerRuntime;

pub(super) const GENERATED_RECIPE_MARKER: &str = "# OMG Development Environment";

pub(super) struct ReviewedGeneratedBuild {
    _directory: tempfile::TempDir,
    original: PathBuf,
    recipe: String,
    pub(super) recipe_path: PathBuf,
    pub(super) ignore_path: PathBuf,
    ignore: String,
    ignore_sources: Vec<(PathBuf, Option<String>)>,
    pub(super) context: PathBuf,
    pub(super) cwd: PathBuf,
    pub(super) program: PathBuf,
    program_sha256: String,
    pub(super) environment: BTreeMap<String, String>,
    review: crate::core::security::package_review::PackageReview,
    source: crate::core::security::vulnerability::VulnerabilityScanner,
}

pub(super) fn generated_recipe(path: &Path) -> Result<Option<String>> {
    use std::io::Read as _;
    const MAX_RECIPE_BYTES: u64 = 1024 * 1024;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // open(2) / CWE-59: refuse symlinks on the recipe leaf so a symlink
        // swapped into place cannot redirect inspection to an unintended file.
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Cannot inspect recipe {}", path.display()));
        }
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(None);
    }
    let mut raw = Vec::new();
    file.take(MAX_RECIPE_BYTES + 1).read_to_end(&mut raw)?;
    // A truncated prefix cannot establish that a recipe is custom.
    anyhow::ensure!(
        raw.len() as u64 <= MAX_RECIPE_BYTES,
        "Cannot inspect recipe {} exceeding {MAX_RECIPE_BYTES} bytes",
        path.display()
    );
    let content = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
    if !content
        .split(|byte| *byte == b'\n')
        .any(|line| line.trim_ascii() == GENERATED_RECIPE_MARKER.as_bytes())
    {
        return Ok(None);
    }
    let recipe = String::from_utf8(raw)
        .with_context(|| format!("OMG-generated recipe {} is not valid UTF-8", path.display()))?;
    Ok(Some(recipe))
}

impl ReviewedGeneratedBuild {
    pub(super) fn prepare(
        runtime: ContainerRuntime,
        dockerfile: &Path,
        tag: &str,
        context: &Path,
        no_cache: bool,
        build_args: &[String],
        target: Option<&str>,
    ) -> Result<Option<Self>> {
        use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
        use sha2::{Digest as _, Sha256};
        let Some(recipe) = generated_recipe(dockerfile)? else {
            return Ok(None);
        };
        crate::core::security::policy::require_native_plan_support("OMG-generated container")?;
        let cwd = std::env::current_dir()?.canonicalize()?;
        let original = dockerfile.canonicalize()?;
        let context = context.canonicalize()?;
        anyhow::ensure!(
            context.is_dir() && original.starts_with(&context),
            "OMG-generated recipes require a local build context containing the recipe"
        );
        anyhow::ensure!(
            runtime != ContainerRuntime::Podman
                || original.extension().is_none_or(|ext| ext != "in"),
            "Reviewed OMG recipes cannot use Podman .in preprocessing; use a plain generated Dockerfile"
        );
        let filename = original
            .file_name()
            .and_then(|name| name.to_str())
            .context("OMG-generated recipe filename must be UTF-8")?;
        let specific = |suffix: &str| original.with_file_name(format!("{filename}.{suffix}"));
        let priorities = match runtime {
            ContainerRuntime::Docker => {
                vec![specific("dockerignore"), context.join(".dockerignore")]
            }
            ContainerRuntime::Podman => vec![
                context.join(".containerignore"),
                context.join(".dockerignore"),
                specific("dockerignore"),
                specific("containerignore"),
            ],
        };
        let mut ignore_sources = Vec::new();
        let mut ignore = String::new();
        for path in priorities {
            let value = crate::config::mise_env::read_bounded_regular_file(&path)?;
            let found = value.is_some();
            if let Some(content) = &value {
                ignore.clone_from(content);
            }
            ignore_sources.push((path, value));
            if found {
                break;
            }
        }
        let directory = tempfile::Builder::new()
            .prefix("omg-container-review-")
            .tempdir()?;
        anyhow::ensure!(
            !directory.path().canonicalize()?.starts_with(&context),
            "Reviewed container snapshots require a temporary directory outside the build context"
        );
        let recipe_path = directory.path().join(filename);
        let ignore_path = directory.path().join(format!("{filename}.dockerignore"));
        std::fs::write(&recipe_path, &recipe)?;
        std::fs::write(&ignore_path, &ignore)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&recipe_path, &ignore_path] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
            }
        }
        let prefer_test_which = crate::core::paths::test_mode() || cfg!(test);
        let program = resolve_container_runtime_program(runtime.command(), prefer_test_which)?;
        let program_sha256 = crate::runtimes::security::file_digest(&program, 512 * 1024 * 1024)?.0;
        let mut environment = std::env::vars_os()
            .filter_map(|(key, value)| {
                let Ok(key_str) = key.into_string() else {
                    return Some(Err(anyhow::anyhow!(
                        "Generated build environment key is not UTF-8"
                    )));
                };
                if is_scrubbed_build_env_key(&key_str) {
                    return None;
                }
                match value.into_string() {
                    Ok(val_str) => Some(Ok((key_str, val_str))),
                    Err(_) => Some(Err(anyhow::anyhow!(
                        "Generated build environment value is not UTF-8"
                    ))),
                }
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        if runtime == ContainerRuntime::Docker {
            environment.insert("DOCKER_BUILDKIT".into(), "1".into());
        }
        let environment_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&environment)?));
        let recipe_sha256 = hex::encode(Sha256::digest(recipe.as_bytes()));
        let images = recipe
            .lines()
            .filter(|line| line.trim_start().starts_with("FROM "))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            !images.is_empty(),
            "OMG-generated recipe has no base image declaration"
        );
        let image_labels = images
            .iter()
            .map(|line| {
                line.split_whitespace()
                    .nth(1)
                    .filter(|image| crate::core::security::validate_image_ref(image).is_ok())
                    .unwrap_or("unresolved image reference")
            })
            .collect::<Vec<_>>();
        let transaction = serde_json::to_string(&serde_json::json!({
            "kind":"omg-generated-container-v1", "recipe":original,"recipe_sha256":recipe_sha256,
            "context":context,"cwd":cwd,"runtime":runtime,"program":program,"program_sha256":program_sha256,
            "images":images,"tag":tag,"target":target,"no_cache":no_cache,"build_args":build_args,
            "environment_sha256":environment_sha256,"ignore_sources":ignore_sources,
        }))?;
        let gaps = vec![
            format!("OMG-generated recipe: {}. Declared base image(s): {}. Output tag: {tag}. Stage: {}. Cache disabled: {no_cache}.", original.display(), image_labels.join("; "), target.unwrap_or("default")),
            "Base-image layers, distribution package resolution, installed runtime versions and transitive dependencies have no resolved CVE assessment for this build. Known package restrictions cannot be evaluated against an unresolved package inventory.".into(),
            "Installer checksums authenticate downloaded bytes; they do not establish CVE coverage or protection against undisclosed zero-days. Mutable image tags, remote repository results and copied project files remain unassessed. Accepting this recipe keeps coverage UNKNOWN.".into(),
        ];
        let package = SecurityPackage {
            name: "omg-generated-container".into(),
            version: "unresolved".into(),
            origin: SecurityOrigin::Unknown,
            architecture: None,
            advisory_source: None,
            description: String::new(),
            licenses: Vec::new(),
        };
        let source = crate::core::security::vulnerability::VulnerabilityScanner::new();
        let review = crate::core::security::package_review::review(
            &[package],
            &transaction,
            &gaps,
            &source,
        )?;
        Ok(Some(Self {
            _directory: directory,
            original,
            recipe,
            recipe_path,
            ignore_path,
            ignore,
            ignore_sources,
            context,
            cwd,
            program,
            program_sha256,
            environment,
            review,
            source,
        }))
    }

    pub(super) fn verify(&self) -> Result<()> {
        self.review.verify(&self.source)?;
        anyhow::ensure!(
            generated_recipe(&self.original)?.as_deref() == Some(self.recipe.as_str())
                && self.context.canonicalize()? == self.context
                && self.cwd.canonicalize()? == self.cwd
                && crate::config::mise_env::read_bounded_regular_file(&self.recipe_path)?
                    .as_deref()
                    == Some(self.recipe.as_str())
                && crate::config::mise_env::read_bounded_regular_file(&self.ignore_path)?
                    .as_deref()
                    == Some(self.ignore.as_str())
                && crate::runtimes::security::file_digest(&self.program, 512 * 1024 * 1024)?.0
                    == self.program_sha256,
            "Generated container recipe, builder or review snapshot changed; review the build again"
        );
        for (path, expected) in &self.ignore_sources {
            anyhow::ensure!(
                crate::config::mise_env::read_bounded_regular_file(path)? == *expected,
                "Container ignore rules changed after review; review the build again"
            );
        }
        crate::core::security::policy::require_native_plan_support("OMG-generated container")?;
        Ok(())
    }
}

fn resolve_container_runtime_program(command: &str, prefer_test_which: bool) -> Result<PathBuf> {
    if prefer_test_which {
        Ok(which::which(command)?.canonicalize()?)
    } else {
        crate::core::privilege::root_controlled_program_path(command)
    }
}

fn is_scrubbed_build_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("OPENSSL_")
        || matches!(
            upper.as_str(),
            "GLIBC_TUNABLES"
                | "GCONV_PATH"
                | "BASH_ENV"
                | "ENV"
                | "PROMPT_COMMAND"
                | "IFS"
                | "CDPATH"
                | "NODE_OPTIONS"
                | "PYTHONPATH"
        )
}

#[cfg(test)]
mod review_hardening_tests {
    use super::*;

    #[test]
    fn runtime_program_resolution_and_env_scrubbing_helpers_work() {
        assert!(resolve_container_runtime_program("omg-missing-runtime-xyz", false).is_err());
        assert!(is_scrubbed_build_env_key("LD_PRELOAD"));
        assert!(is_scrubbed_build_env_key("NODE_OPTIONS"));
        assert!(!is_scrubbed_build_env_key("PATH"));
    }
}
