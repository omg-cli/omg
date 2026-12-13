//! Manage package control files and installed file lists in the dpkg info directory.

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::super::debian_arch;
use super::rollback::publish_new_file;

pub(super) const DPKG_INFO_DIR: &str = "/var/lib/dpkg/info";

fn publish_info_file(
    dest: &Path,
    mut source: impl Read,
    mode: u32,
    rollback_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let parent = dest.parent().context("Missing dpkg info directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to stage dpkg info file {}", dest.display()))?;
    std::io::copy(&mut source, temporary.as_file_mut())
        .with_context(|| format!("Failed to write dpkg info file {}", dest.display()))?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(|| format!("Failed to sync dpkg info file {}", dest.display()))?;
    publish_new_file(temporary, dest)?;
    // Directory sync can fail after publication. The file already belongs
    // to rollback at this point, even if the caller receives an error.
    rollback_paths.push(dest.to_path_buf());
    crate::core::safe_ops::sync_parent_directory_sync(dest)
}

pub(super) fn copy_control_file(
    src: &Path,
    dest: &Path,
    rollback_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let source = fs::File::open(src).with_context(|| {
        format!(
            "Failed to copy dpkg control file {} -> {}",
            src.display(),
            dest.display()
        )
    })?;
    let mode = source.metadata()?.permissions().mode() & 0o777;
    publish_info_file(dest, source, mode, rollback_paths)
}

pub(super) fn write_dpkg_file_list(
    info_dir: &Path,
    package_name: &str,
    package_files: &[PathBuf],
    rollback_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    // The dpkg state directory already exists when the locks are held.
    match fs::create_dir(info_dir) {
        Ok(()) => rollback_paths.push(info_dir.to_path_buf()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::ensure!(
                fs::symlink_metadata(info_dir)?.is_dir(),
                "Expected a dpkg info directory at {}",
                info_dir.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to create dpkg info directory {}",
                    info_dir.display()
                )
            });
        }
    }
    let mut lines = Vec::with_capacity(package_files.len());
    for path in package_files {
        let mut line = path
            .to_str()
            .context("Installed package path contains invalid UTF-8")?
            .to_string();
        anyhow::ensure!(
            !line.contains(['\n', '\r']),
            "Installed package path contains a line break"
        );
        if fs::symlink_metadata(path)?.file_type().is_dir() && !line.ends_with('/') {
            line.push('/');
        }
        lines.push(line);
    }
    lines.sort_unstable();
    lines.dedup();
    let contents = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    let destination = info_dir.join(format!("{package_name}.list"));
    publish_info_file(&destination, contents.as_bytes(), 0o644, rollback_paths)
}

pub(super) fn dpkg_info_candidates(package_name: &str, extension: &str) -> [PathBuf; 3] {
    // Probe the canonical Debian architecture first, then the raw Rust ARCH
    // for compatibility with old local state, then the unqualified fallback.
    let arch = debian_arch();
    [
        Path::new(DPKG_INFO_DIR).join(format!("{package_name}:{arch}.{extension}")),
        Path::new(DPKG_INFO_DIR).join(format!(
            "{package_name}:{}.{extension}",
            std::env::consts::ARCH
        )),
        Path::new(DPKG_INFO_DIR).join(format!("{package_name}.{extension}")),
    ]
}

pub(super) fn existing_dpkg_info_file(package_name: &str, extension: &str) -> Option<PathBuf> {
    dpkg_info_candidates(package_name, extension)
        .into_iter()
        .find(|path| path.exists())
}

pub(super) fn remove_package_files(package_name: &str) -> Result<()> {
    let list_path = existing_dpkg_info_file(package_name, "list")
        .ok_or_else(|| anyhow::anyhow!("No .list file found for {package_name}"))?;
    let conffiles_path = existing_dpkg_info_file(package_name, "conffiles");
    let removed_count = remove_package_files_from_paths(&list_path, conffiles_path.as_deref())?;
    tracing::debug!("Removed {removed_count} files from {package_name}");
    Ok(())
}

/// Ignore blank records without trimming whitespace from filenames.
/// The file list and conffile lookup must agree on the exact path.
fn dpkg_path_lines(content: &str) -> impl Iterator<Item = &str> {
    content.lines().filter(|line| !line.trim().is_empty())
}

/// Load a package's `.conffiles` entries once into a set so removal does not
/// re-read the file from disk for every path in `.list`.
fn load_conffiles(conffiles_path: Option<&Path>) -> Result<std::collections::HashSet<PathBuf>> {
    let Some(path) = conffiles_path else {
        return Ok(std::collections::HashSet::new());
    };
    let content =
        fs::read_to_string(path).with_context(|| format!("Failed to read {}", path.display()))?;
    Ok(dpkg_path_lines(&content).map(PathBuf::from).collect())
}

pub(super) fn remove_package_files_from_paths(
    list_path: &Path,
    conffiles_path: Option<&Path>,
) -> Result<usize> {
    let list_content = fs::read_to_string(list_path)
        .with_context(|| format!("Failed to read {}", list_path.display()))?;
    let conffiles = load_conffiles(conffiles_path)?;

    // Parse file paths - collect files and directories separately. Standard
    // dpkg `.list` files omit trailing slashes on directories, so inspect
    // symlink_metadata rather than relying solely on a trailing `/`.
    let mut files_to_remove = Vec::new();
    let mut dirs_to_remove = Vec::new();

    for line in dpkg_path_lines(&list_content) {
        let path = PathBuf::from(line);
        if line.ends_with('/') {
            dirs_to_remove.push(path);
        } else {
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_dir() => dirs_to_remove.push(path),
                Ok(_) => files_to_remove.push(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to inspect {}", path.display()));
                }
            }
        }
    }

    files_to_remove.reverse();

    let mut removed_count = 0;

    for file_path in &files_to_remove {
        if conffiles.contains(file_path) {
            tracing::debug!("Skipping conffile: {}", file_path.display());
            continue;
        }

        fs::remove_file(file_path)
            .with_context(|| format!("Failed to remove {}", file_path.display()))?;
        removed_count += 1;
        tracing::trace!("Removed: {}", file_path.display());
    }

    // Try to remove empty directories deepest-first, independent of the
    // ordering used by the package's `.list` file.
    dirs_to_remove.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for dir_path in &dirs_to_remove {
        if fs::symlink_metadata(dir_path).is_ok_and(|metadata| metadata.file_type().is_dir())
            && let Ok(mut entries) = fs::read_dir(dir_path)
            && entries.next().is_none()
            && let Err(e) = fs::remove_dir(dir_path)
        {
            tracing::trace!("Could not remove directory {}: {}", dir_path.display(), e);
        }
    }

    Ok(removed_count)
}

/// Clean up dpkg info files after removal
pub(super) fn cleanup_dpkg_info_files(package_name: &str) -> Result<()> {
    let extensions_to_remove = [
        "list", "md5sums", "prerm", "postinst", "preinst", "postrm", "triggers", "shlibs",
        "symbols",
    ];

    let mut removed_count = 0;

    for ext in &extensions_to_remove {
        for file_path in dpkg_info_candidates(package_name, ext) {
            if !file_path.exists() {
                continue;
            }
            fs::remove_file(&file_path)
                .with_context(|| format!("Failed to remove {}", file_path.display()))?;
            removed_count += 1;
            tracing::trace!("Removed: {}", file_path.display());
        }
    }

    tracing::debug!("Cleaned up {removed_count} info files for {package_name} (kept conffiles)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_file_with_trailing_space_preserves_its_sibling() -> Result<()> {
        let root = tempfile::tempdir()?;
        let sibling = root.path().join("report");
        let installed = root.path().join("report ");
        fs::write(&sibling, b"unrelated")?;
        fs::write(&installed, b"package")?;

        let info = root.path().join("info");
        write_dpkg_file_list(
            &info,
            "demo",
            std::slice::from_ref(&installed),
            &mut Vec::new(),
        )?;
        let removed = remove_package_files_from_paths(&info.join("demo.list"), None)?;

        assert_eq!(removed, 1);
        assert_eq!(fs::read(&sibling)?, b"unrelated");
        assert!(!installed.try_exists()?);
        Ok(())
    }

    #[test]
    fn conffile_with_trailing_space_protects_only_the_exact_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        let installed = root.path().join("settings");
        let config = root.path().join("settings ");
        fs::write(&installed, b"package")?;
        fs::write(&config, b"user settings")?;

        let info = root.path().join("info");
        write_dpkg_file_list(
            &info,
            "demo",
            &[installed.clone(), config.clone()],
            &mut Vec::new(),
        )?;
        let conffiles = info.join("demo.conffiles");
        fs::write(&conffiles, format!("{}\n", config.display()))?;
        let removed = remove_package_files_from_paths(&info.join("demo.list"), Some(&conffiles))?;

        assert_eq!(removed, 1);
        assert!(!installed.try_exists()?);
        assert_eq!(fs::read(&config)?, b"user settings");
        Ok(())
    }
}
