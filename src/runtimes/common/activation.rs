//! Validate runtime launchers and switch the current version under the mutation lease.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::{RuntimeLease, is_valid_version_dir};

/// Require a regular file at `path`. Symlinks, directories, and missing paths fail closed.
pub(crate) fn require_regular_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => anyhow::bail!(
            "Expected a regular file at {}, found a symlink or special path",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("Missing required runtime binary: {}", path.display())
        }
        Err(error) => Err(error)
            .with_context(|| format!("Failed to inspect runtime binary: {}", path.display())),
    }
}

/// [`super::activate_version`] for a caller that already holds the mutation lease.
pub(crate) fn activate_version_with_lease(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
    mutation_lease: &RuntimeLease,
) -> Result<()> {
    require_regular_file(&versions_dir.join(version).join(expected_binary))?;
    set_current_version_with_lease(versions_dir, version, mutation_lease)
}

/// [`super::activate_version_with_linked_binary`] for a caller that already holds
/// the mutation lease.
pub(crate) fn activate_version_with_linked_binary_with_lease(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
    mutation_lease: &RuntimeLease,
) -> Result<()> {
    require_internal_runtime_binary(&versions_dir.join(version), expected_binary)?;
    set_current_version_with_lease(versions_dir, version, mutation_lease)
}

pub(crate) fn require_internal_runtime_binary(
    version_dir: &Path,
    expected_binary: &Path,
) -> Result<()> {
    let candidate = version_dir.join(expected_binary);
    let metadata = fs::symlink_metadata(&candidate)
        .with_context(|| format!("Failed to inspect runtime binary: {}", candidate.display()))?;
    if metadata.is_file() {
        return Ok(());
    }
    if !metadata.file_type().is_symlink() {
        anyhow::bail!(
            "Expected a regular file or internal symlink at {}, found a special path",
            candidate.display()
        );
    }

    let canonical_version = fs::canonicalize(version_dir).with_context(|| {
        format!(
            "Failed to resolve runtime version directory: {}",
            version_dir.display()
        )
    })?;
    let canonical_binary = fs::canonicalize(&candidate)
        .with_context(|| format!("Failed to resolve runtime binary: {}", candidate.display()))?;
    if !canonical_binary.starts_with(&canonical_version) {
        anyhow::bail!(
            "Runtime binary symlink escapes version directory: {}",
            candidate.display()
        );
    }
    require_regular_file(&canonical_binary)
}

/// Create or update the current symlink while holding the mutation lease.
pub(crate) fn set_current_version_with_lease(
    versions_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;

    let current_link = versions_dir.join("current");
    let version_dir = versions_dir.join(version);

    if !is_valid_version_dir(&version_dir) {
        anyhow::bail!(
            "Version {version} is not installed as a valid directory. Install it first with: omg use <runtime>@{version}"
        );
    }

    crate::runtimes::security::require_prepared(&version_dir, &version_dir)?;

    #[cfg(not(unix))]
    anyhow::bail!("Runtime version switching is unsupported on this platform");

    #[cfg(unix)]
    {
        match fs::symlink_metadata(&current_link) {
            Ok(metadata) if !metadata.file_type().is_symlink() => {
                anyhow::bail!(
                    "Refusing to replace non-symlink current runtime path: {}",
                    current_link.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect current runtime path: {}",
                        current_link.display()
                    )
                });
            }
        }

        let temp_link = tempfile::Builder::new()
            .prefix(".current-")
            .tempfile_in(versions_dir)
            .with_context(|| {
                format!(
                    "Failed to create temporary runtime link in {}",
                    versions_dir.display()
                )
            })?
            .into_temp_path();
        fs::remove_file(&temp_link).with_context(|| {
            format!(
                "Failed to prepare temporary runtime link: {}",
                temp_link.display()
            )
        })?;
        std::os::unix::fs::symlink(&version_dir, &temp_link).with_context(|| {
            format!(
                "Failed to create temporary runtime link: {}",
                temp_link.display()
            )
        })?;
        fs::rename(&temp_link, &current_link).with_context(|| {
            format!(
                "Failed to activate runtime version {version} at {}",
                current_link.display()
            )
        })?;

        Ok(())
    }
}

/// Get the current version from the "current" symlink
pub(crate) fn get_current_version(versions_dir: &Path) -> Option<String> {
    let current_link = versions_dir.join("current");
    let target = fs::read_link(&current_link).ok()?;
    let version = target.file_name()?.to_string_lossy().into_owned();
    let expected = versions_dir.join(&version);
    if !is_valid_version_dir(&expected) {
        return None;
    }

    let target = if target.is_absolute() {
        target
    } else {
        current_link.parent()?.join(target)
    };
    let target = fs::canonicalize(target).ok()?;
    let expected = fs::canonicalize(expected).ok()?;
    (target == expected).then_some(version)
}
