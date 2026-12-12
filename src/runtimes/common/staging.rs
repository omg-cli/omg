//! Prepare runtime installs and atomically publish or exchange the staged tree.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

use super::{
    INSTALL_MARKER, RuntimeLease, blocked_install_destination, is_valid_version_dir,
    try_lock_runtime_file,
};

/// Remove all contents of `dir` without removing `dir` itself.
///
/// Used when a staged extraction must be retried with a different layout:
/// the staging directory stays put so its same-filesystem atomic publish
/// still holds.
pub(crate) fn clear_dir_contents(dir: &Path) -> Result<()> {
    for entry in
        fs::read_dir(dir).with_context(|| format!("Failed to re-stage {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_symlink() || path.is_file() {
            fs::remove_file(&path)?;
        } else {
            fs::remove_dir_all(&path)?;
        }
    }
    Ok(())
}

/// Begin a same-filesystem staged runtime install.
///
/// Extraction writes into the returned staging directory, which only becomes
/// the final version directory when [`complete_staged_install`] publishes it
/// after a successful extraction. An interrupted install therefore never
/// leaves a version directory that looks installed.
pub(crate) fn begin_staged_install(versions_dir: &Path) -> Result<tempfile::TempDir> {
    crate::core::paths::create_private_data_directory(versions_dir).with_context(|| {
        format!(
            "Failed to create runtime versions directory: {}",
            versions_dir.display()
        )
    })?;
    tempfile::Builder::new()
        .prefix(".install-")
        .tempdir_in(versions_dir)
        .with_context(|| {
            format!(
                "Failed to create runtime staging directory in {}",
                versions_dir.display()
            )
        })
}

/// Atomically publish a staged runtime installation.
///
/// Writes the completion marker, then renames the staging directory into its
/// final path on the same filesystem. Fails if the final path appeared during
/// staging (for example, a concurrent install).
pub(crate) fn complete_staged_install(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(
        version_dir
            .parent()
            .context("Runtime version has no parent")?,
        ".mutation.lock",
    )?;
    complete_staged_install_with_lease(staging, version_dir, version, &mutation_lease)
}

/// [`complete_staged_install`] for a caller that already holds the versions
/// directory mutation lease. Rust toolchain operations hold one lease across
/// the whole mutation; nested publication must reuse it because flock is not
/// re-entrant within a process.
pub(crate) fn complete_staged_install_with_lease(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    crate::runtimes::security::require_prepared(staging.path(), version_dir)?;
    write_install_marker(staging.path(), version)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staging.path(),
            rustix::fs::CWD,
            version_dir,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .with_context(|| {
            format!(
                "Failed to publish runtime installation at {}",
                version_dir.display()
            )
        })
        .map_err(|error| {
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::EXIST)
                && fs::symlink_metadata(version_dir).is_ok()
                && !is_valid_version_dir(version_dir)
            {
                error.context(blocked_install_destination(version_dir))
            } else {
                error
            }
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    anyhow::bail!("Atomic runtime publication is unsupported on this platform")
}

/// Atomically replace a published runtime directory with a staged successor.
///
/// The staging guard owns the retired tree after the exchange. Publication
/// never removes the version path, even if the process exits before cleanup.
/// This does not guarantee durability across power loss.
pub(crate) fn replace_staged_install(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(
        version_dir
            .parent()
            .context("Runtime version has no parent")?,
        ".mutation.lock",
    )?;
    replace_staged_install_with_lease(staging, version_dir, version, &mutation_lease)
}

/// [`replace_staged_install`] for a caller that already holds the mutation
/// lease (see [`complete_staged_install_with_lease`]).
pub(crate) fn replace_staged_install_with_lease(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    crate::runtimes::security::require_prepared(staging.path(), version_dir)?;
    write_install_marker(staging.path(), version)?;
    if !is_valid_version_dir(version_dir) {
        anyhow::bail!(
            "Cannot replace missing or invalid runtime version: {}",
            version_dir.display()
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staging.path(),
            rustix::fs::CWD,
            version_dir,
            rustix::fs::RenameFlags::EXCHANGE,
        )
        .with_context(|| {
            format!(
                "Failed to atomically replace runtime version at {}",
                version_dir.display()
            )
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    anyhow::bail!("Atomic runtime replacement is unsupported on this platform")
}

fn write_install_marker(version_dir: &Path, version: &str) -> Result<()> {
    let mut marker = tempfile::NamedTempFile::new_in(version_dir).with_context(|| {
        format!(
            "Failed to create install marker in {}",
            version_dir.display()
        )
    })?;
    writeln!(marker, "{version}")?;
    marker.as_file_mut().sync_all()?;
    marker
        .persist(version_dir.join(INSTALL_MARKER))
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Failed to persist install marker in {}",
                version_dir.display()
            )
        })?;
    Ok(())
}
