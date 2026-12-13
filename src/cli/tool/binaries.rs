//! Staged binary validation, receipt hashes and shared command links.

use super::venv::is_venv_base_entry;
use crate::cli::style;
use anyhow::{Context, Result};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

pub(super) fn tool_binary_hashes(install_dir: &Path) -> Result<BTreeMap<String, String>> {
    let canonical_install = fs::canonicalize(install_dir)?;
    let is_venv = install_dir.join("pyvenv.cfg").is_file();
    let mut hashes = BTreeMap::new();
    for directory in tool_binary_dirs(install_dir) {
        if !crate::runtimes::common::is_runtime_payload_dir(&directory) {
            continue;
        }
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if is_venv && is_venv_base_entry(install_dir, &path)? {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() && !metadata.is_symlink() {
                continue;
            }
            let target = fs::canonicalize(&path)?;
            if !target.starts_with(&canonical_install) || !target.is_file() {
                anyhow::bail!("Cannot hash uncontained tool binary: {}", path.display());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if fs::metadata(&target)?.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            let mut file = fs::File::open(&target)?;
            let mut hasher = Sha256::new();
            let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            let relative = path.strip_prefix(install_dir).unwrap_or(&path);
            hashes.insert(
                relative.to_string_lossy().replace('\\', "/"),
                hex::encode(hasher.finalize()),
            );
        }
    }
    Ok(hashes)
}

fn tool_binary_dirs(install_dir: &Path) -> [PathBuf; 2] {
    [
        install_dir.join("bin"),
        install_dir.join("node_modules").join(".bin"),
    ]
}

pub(super) fn validate_tool_binary_containment(install_dir: &Path) -> Result<()> {
    let canonical_install = fs::canonicalize(install_dir).with_context(|| {
        format!(
            "Failed to resolve staged tool directory {}",
            install_dir.display()
        )
    })?;
    let is_venv = install_dir.join("pyvenv.cfg").is_file();
    for directory in tool_binary_dirs(install_dir) {
        if !crate::runtimes::common::is_runtime_payload_dir(&directory) {
            continue;
        }
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            if is_venv && is_venv_base_entry(install_dir, &path)? {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() && !metadata.is_symlink() {
                continue;
            }
            let target = fs::canonicalize(&path).with_context(|| {
                format!("Tool binary entry cannot be resolved: {}", path.display())
            })?;
            if !target.starts_with(&canonical_install) {
                anyhow::bail!(
                    "Refusing tool binary entry outside its installation: {} -> {}",
                    path.display(),
                    target.display()
                );
            }
        }
    }
    Ok(())
}

/// Whether an existing shared-bin entry may be replaced by a new link.
///
/// The shared bin directory is exposed on PATH via the omg shell hook, so a
/// tool install must never replace commands it does not own: only symlinks
/// that point back into this package's install directory are ours to swap.
/// Regular files (the user's own scripts or real system-style installs) and
/// links into other locations are left untouched.
pub(super) fn is_managed_link(dest: &Path, install_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::symlink_metadata(dest).is_ok_and(|metadata| {
            metadata.is_symlink()
                && fs::read_link(dest).is_ok_and(|target| {
                    target.strip_prefix(install_dir).is_ok_and(|relative| {
                        relative.components().next().is_some()
                            && relative
                                .components()
                                .all(|part| matches!(part, std::path::Component::Normal(_)))
                    })
                })
        })
    }
    #[cfg(not(unix))]
    {
        // Non-Unix installs copy files instead of symlinking; without a link
        // target there is no ownership proof, so existing entries are never
        // replaced and installs of a colliding name fail loudly below.
        !dest.exists()
    }
}

pub(super) fn cleanup_broken_managed_links(bin_dir: &Path, install_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Ok(entries) = fs::read_dir(bin_dir) {
        for entry in entries {
            let path = entry?.path();
            if is_managed_link(&path, install_dir) && !path.exists() {
                fs::remove_file(path)?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (bin_dir, install_dir);
    Ok(())
}

#[cfg(unix)]
struct LinkChange {
    destination: PathBuf,
    target: PathBuf,
    previous: Option<PathBuf>,
}

#[cfg(unix)]
impl LinkChange {
    fn undo(&self) -> Result<()> {
        match fs::read_link(&self.destination) {
            Ok(current) if current == self.target => fs::remove_file(&self.destination)?,
            Ok(_) => anyhow::bail!("Command link changed during activation"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        if let Some(previous) = &self.previous {
            symlink(previous, &self.destination)?;
        }
        Ok(())
    }
}

pub(super) fn link_binaries(
    install_dir: &Path,
    bin_dir: &Path,
    skip_venv_base_tools: bool,
) -> Result<usize> {
    #[cfg(unix)]
    {
        let mut changes = Vec::new();
        let result = publish_binaries(install_dir, bin_dir, skip_venv_base_tools, &mut changes);
        if let Err(error) = result {
            let mut failures = Vec::new();
            for change in changes.iter().rev() {
                if let Err(restore) = change.undo() {
                    failures.push(format!("{}: {restore}", change.destination.display()));
                }
            }
            if !failures.is_empty() {
                return Err(error).context(format!(
                    "Command rollback incomplete: {}",
                    failures.join(", ")
                ));
            }
            return Err(error);
        }
        result
    }
    #[cfg(not(unix))]
    publish_binaries(install_dir, bin_dir, skip_venv_base_tools)
}

fn publish_binaries(
    install_dir: &Path,
    bin_dir: &Path,
    skip_venv_base_tools: bool,
    #[cfg(unix)] changes: &mut Vec<LinkChange>,
) -> Result<usize> {
    println!("  {} Linking binaries...", style::dim("→"));

    // Find binaries in standard locations within the isolated install dir
    // Standard locations: /bin, /node_modules/.bin (npm)

    let search_dirs = tool_binary_dirs(install_dir);
    let canonical_install = fs::canonicalize(install_dir)?;

    let mut linked = 0;

    for dir in search_dirs {
        if !crate::runtimes::common::is_runtime_payload_dir(&dir) {
            continue;
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.is_file() {
                let Some(filename) = path.file_name() else {
                    continue;
                };
                if skip_venv_base_tools && is_venv_base_entry(install_dir, &path)? {
                    continue;
                }
                let target = fs::canonicalize(&path)?;
                if !target.starts_with(&canonical_install) {
                    anyhow::bail!(
                        "Refusing tool binary entry outside its installation: {} -> {}",
                        path.display(),
                        target.display()
                    );
                }
                // Check if executable (heuristic)
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = path.metadata()
                        && meta.permissions().mode() & 0o111 == 0
                    {
                        continue; // Not executable
                    }
                }

                let dest = bin_dir.join(filename);

                let occupied = match dest.symlink_metadata() {
                    Ok(_) => true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => {
                        return Err(error).context("Failed to inspect command destination");
                    }
                };
                if occupied && !is_managed_link(&dest, install_dir) {
                    println!(
                        "    {} Refusing to replace existing command {} (not owned by this tool)",
                        style::warning("⚠"),
                        filename.to_string_lossy()
                    );
                    continue;
                }

                #[cfg(unix)]
                {
                    let previous = if occupied {
                        let target = fs::read_link(&dest)?;
                        fs::remove_file(&dest)?;
                        Some(target)
                    } else {
                        None
                    };
                    let change = LinkChange {
                        destination: dest,
                        target: path.clone(),
                        previous,
                    };
                    let publication = symlink(&path, &change.destination);
                    if publication.is_ok() || change.previous.is_some() {
                        changes.push(change);
                    }
                    publication.context("Failed to symlink binary")?;
                }
                #[cfg(not(unix))]
                std::fs::copy(&path, &dest).context("Failed to copy binary")?;

                // If the tool name matches the binary name, or if we requested a specific tool, print it
                println!(
                    "    {} Linked {}",
                    style::success("+"),
                    filename.to_string_lossy()
                );
                linked += 1;
            }
        }
    }

    if linked > 0 {
        println!(
            "  {} {} binaries available in {}",
            style::success("✓"),
            linked,
            style::info(&bin_dir.to_string_lossy())
        );
    }

    Ok(linked)
}
