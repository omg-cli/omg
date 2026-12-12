//! Map tar entries to the extraction root and track filesystem changes for rollback.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

use super::rollback::publish_new_file;

/// Debian archives may describe their own root. Skip this metadata so neither
/// reader changes the destination's mode or records it as a package path.
fn is_root_directory_marker(entry: &tar::Entry<'_, impl Read>) -> bool {
    entry.header().entry_type().is_dir()
        && entry.size() == 0
        && matches!(entry.path_bytes().as_ref(), b"." | b"./")
}

/// Map a data.tar entry path onto an absolute path under `root`, rejecting
/// anything that is not a plain relative path.
///
/// Debian data.tar entries are conventionally `./usr/bin/tool`; this accepts
/// that form (and plain `usr/bin/tool`) while explicitly rejecting parent
/// components and other non-normal components instead of letting the kernel
/// resolve them at extraction time.
fn data_tar_entry_path(root: &Path, entry_path: &Path) -> Result<PathBuf> {
    // The dpkg file list stores UTF-8. Never publish a different filename
    // by substituting the replacement character for undecodable bytes.
    let text = entry_path.to_str().context("Archive path is not UTF-8")?;
    let rel = text.strip_prefix("./").unwrap_or(text);

    let mut resolved = root.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => resolved.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                anyhow::bail!(
                    "Unsafe data.tar entry (parent component): {}",
                    entry_path.display()
                )
            }
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "Unsafe data.tar entry (absolute or prefixed): {}",
                    entry_path.display()
                )
            }
        }
    }

    if resolved == root {
        anyhow::bail!("data.tar entry resolves to the filesystem root");
    }
    Ok(resolved)
}

/// Validate a symlink target and return the target to store, rewriting
/// absolute targets onto the extraction root per dpkg's chroot semantics.
///
/// The link's parent directory is expressed relative to `root`, then the
/// target's components are applied with a depth counter: a `..` at depth zero
/// is rejected. dpkg treats an absolute target inside a package as relative
/// to the target filesystem root, so `/etc/bar` is re-rooted onto the
/// extraction root instead of rejecting the package; the same depth guard is
/// applied to the rewritten path so it can never escape. This treats the
/// extraction root as the containment boundary regardless of where it lives
/// on disk — for the production root of `/` the two coincide, but tests and
/// future non-root extraction must not be able to pop above their own root.
fn validate_root_relative_link_target(
    root: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<PathBuf> {
    let rel_parent = link_path.strip_prefix(root).unwrap_or(link_path);
    let mut depth = rel_parent
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();

    let mut components = target.components();
    match components.next() {
        Some(Component::RootDir) => {
            // Absolute paths resolve from the filesystem root, so the depth
            // guard restarts at zero instead of the link's parent depth.
            depth = 0;
            let mut rebased = root.to_path_buf();
            for component in components {
                match component {
                    Component::Normal(part) => {
                        rebased.push(part);
                        depth += 1;
                    }
                    Component::ParentDir => {
                        anyhow::ensure!(
                            depth > 0,
                            "Archive symlink escapes the extraction directory: {} -> {}",
                            link_path.display(),
                            target.display()
                        );
                        depth -= 1;
                        rebased.pop();
                    }
                    Component::CurDir => {}
                    Component::RootDir | Component::Prefix(_) => {
                        anyhow::bail!(
                            "Archive symlink target must be relative: {} -> {}",
                            link_path.display(),
                            target.display()
                        )
                    }
                }
            }
            anyhow::ensure!(
                rebased != root,
                "Archive symlink target resolves to the extraction root: {} -> {}",
                link_path.display(),
                target.display()
            );
            Ok(rebased)
        }
        Some(Component::Prefix(_)) => {
            anyhow::bail!(
                "Archive symlink target must be relative: {} -> {}",
                link_path.display(),
                target.display()
            )
        }
        _ => {
            for component in target.components() {
                match component {
                    Component::Normal(_) => depth += 1,
                    Component::CurDir => {}
                    Component::ParentDir => {
                        anyhow::ensure!(
                            depth > 0,
                            "Archive symlink escapes the extraction directory: {} -> {}",
                            link_path.display(),
                            target.display()
                        );
                        depth -= 1;
                    }
                    Component::RootDir | Component::Prefix(_) => {
                        anyhow::bail!(
                            "Archive symlink target must be relative: {} -> {}",
                            link_path.display(),
                            target.display()
                        )
                    }
                }
            }
            Ok(target.to_path_buf())
        }
    }
}

/// A link whose creation is deferred until every regular file has been
/// written, so no regular-file write can traverse a link from the archive.
enum PendingRootLink {
    Symbolic { path: PathBuf, target: PathBuf },
    Hard { path: PathBuf, target: PathBuf },
}

fn create_root_links(
    links: Vec<PendingRootLink>,
    extracted_regular_files: &std::collections::HashSet<PathBuf>,
    installed_files: &mut Vec<PathBuf>,
) -> Result<()> {
    for link in links {
        match link {
            PendingRootLink::Symbolic { path, target } => {
                std::os::unix::fs::symlink(&target, &path).with_context(|| {
                    format!(
                        "Failed to create archive symlink {} -> {}",
                        path.display(),
                        target.display()
                    )
                })?;
                installed_files.push(path);
            }
            PendingRootLink::Hard { path, target } => {
                anyhow::ensure!(
                    extracted_regular_files.contains(&target),
                    "Archive hard-link target was not extracted from this archive: {} -> {}",
                    path.display(),
                    target.display()
                );
                fs::hard_link(&target, &path).with_context(|| {
                    format!(
                        "Failed to create archive hard link {} -> {}",
                        path.display(),
                        target.display()
                    )
                })?;
                installed_files.push(path);
            }
        }
    }
    Ok(())
}

/// Extract package controls into a fresh private directory. Control files
/// are later read or executed by name and must not alias unrelated files.
pub(super) fn extract_tar_stream(reader: &mut dyn Read, dest: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);

    for entry in archive.entries()? {
        let mut entry = entry?;
        if is_root_directory_marker(&entry) {
            continue;
        }
        let dest_path = data_tar_entry_path(dest, &entry.path()?)?;

        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&dest_path)?;
            continue;
        }
        anyhow::ensure!(
            kind.is_file(),
            "Expected a regular control file at {}",
            dest_path.display()
        );
        let parent = dest_path.parent().context("Missing control file parent")?;
        fs::create_dir_all(parent)?;
        let mode = entry.header().mode()? & 0o777;
        write_archive_regular_file(&mut entry, &dest_path, mode)?;
    }

    Ok(())
}

/// A directory header may follow a child that already created its parent.
enum DirectoryOrigin {
    Existing,
    Created,
}

/// Create any missing ancestor directories between `root` and `path`,
/// recording each newly created directory in `installed_files` so rollback can
/// remove the full chain instead of leaving empty residue behind. Ancestors
/// already handled for this archive are skipped.
fn ensure_parent_dirs_recorded(
    path: &Path,
    root: &Path,
    seen: &mut HashMap<PathBuf, DirectoryOrigin>,
    installed_files: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut missing = Vec::new();
    for ancestor in path.ancestors().skip(1) {
        if ancestor == root || seen.contains_key(ancestor) {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                seen.insert(ancestor.to_path_buf(), DirectoryOrigin::Existing);
            }
            Ok(_) => {
                anyhow::bail!(
                    "Extraction parent {} is not a directory",
                    ancestor.display()
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(ancestor.to_path_buf());
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to inspect {} for extraction", ancestor.display())
                });
            }
        }
    }

    // Ancestors arrive nearest-first; create outermost first so each single
    // level `create_dir` sees an existing parent.
    for dir in missing.into_iter().rev() {
        fs::create_dir(&dir)
            .with_context(|| format!("Failed to create directory {}", dir.display()))?;
        seen.insert(dir.clone(), DirectoryOrigin::Created);
        installed_files.push(dir);
    }
    Ok(())
}

/// Existing directories belong in dpkg's file list but must survive rollback.
#[derive(Debug, Default)]
pub(super) struct ExtractedFiles {
    pub(super) rollback_paths: Vec<PathBuf>,
    pub(super) existing_directories: Vec<PathBuf>,
}

/// Error wrapper carrying the files already written before a mid-extraction
/// failure, so the caller can merge them into rollback tracking instead of
/// leaving untracked residue under `/`.
#[derive(Debug)]
pub(super) struct PartialExtractionError {
    pub(super) source: anyhow::Error,
    pub(super) installed_files: Vec<PathBuf>,
}

impl std::fmt::Display for PartialExtractionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for PartialExtractionError {}

pub(super) fn track_partial_extraction<F>(extract: F) -> Result<ExtractedFiles>
where
    F: FnOnce(&mut ExtractedFiles) -> Result<()>,
{
    let mut files = ExtractedFiles::default();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| extract(&mut files)));
    match outcome {
        Ok(Ok(())) => Ok(files),
        Ok(Err(source)) => Err(PartialExtractionError {
            source,
            installed_files: files.rollback_paths,
        }
        .into()),
        Err(_) => Err(PartialExtractionError {
            source: anyhow::anyhow!("Archive extraction panicked"),
            installed_files: files.rollback_paths,
        }
        .into()),
    }
}

fn write_archive_regular_file(entry: &mut dyn Read, entry_path: &Path, mode: u32) -> Result<()> {
    let parent = entry_path
        .parent()
        .context("Archive file path has no parent directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "Failed to create temporary archive file beside {}",
            entry_path.display()
        )
    })?;
    std::io::copy(entry, temporary.as_file_mut())
        .with_context(|| format!("Failed to write archive file: {}", entry_path.display()))?;
    temporary
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    publish_new_file(temporary, entry_path)
}

/// Extract a data.tar payload into the filesystem root with dpkg-like
/// semantics and hardened handling of untrusted entries:
///
/// - regular files are streamed to temporary files and published only at
///   vacant paths. Their names are
///   normalized through [`data_tar_entry_path`], which rejects parent and
///   absolute components;
/// - directories are created and recorded so rollback can remove them;
/// - symbolic links are validated (absolute targets re-rooted onto the
///   extraction root per dpkg chroot semantics; relative and rewritten
///   targets must stay inside the extraction root) and created only after
///   every regular file has been written, so a file entry can never traverse
///   a link defined by the same archive;
/// - hard links are re-created against the already-extracted tree after all
///   files exist;
/// - any other entry type (devices, FIFOs) fails the install explicitly.
pub(super) fn extract_tar_stream_to_root_at(
    root: &Path,
    reader: &mut dyn Read,
    files: &mut ExtractedFiles,
) -> Result<()> {
    let installed_files = &mut files.rollback_paths;
    let mut archive = tar::Archive::new(reader);

    tracing::debug!("Extracting data.tar into {}", root.display());

    let mut pending_links = Vec::new();
    let mut seen_dirs = HashMap::new();
    let mut extracted_regular_files = std::collections::HashSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        if is_root_directory_marker(&entry) {
            continue;
        }
        let entry_path = data_tar_entry_path(root, &entry.path()?)?;
        let entry_type = entry.header().entry_type();

        if entry_type.is_dir() {
            ensure_parent_dirs_recorded(&entry_path, root, &mut seen_dirs, installed_files)?;
            let mode = entry.header().mode()?;
            match fs::create_dir(&entry_path) {
                Ok(()) => {
                    installed_files.push(entry_path.clone());
                    seen_dirs.insert(entry_path.clone(), DirectoryOrigin::Created);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    anyhow::ensure!(
                        fs::symlink_metadata(&entry_path)?.is_dir(),
                        "Extraction path {} is not a directory",
                        entry_path.display()
                    );
                    if !matches!(seen_dirs.get(&entry_path), Some(DirectoryOrigin::Created)) {
                        files.existing_directories.push(entry_path);
                        continue;
                    }
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to create directory {}", entry_path.display())
                    });
                }
            }
            fs::set_permissions(&entry_path, fs::Permissions::from_mode(mode)).with_context(
                || format!("Failed to apply directory mode to {}", entry_path.display()),
            )?;
            continue;
        }

        if entry_type.is_symlink() {
            let target = entry
                .link_name()?
                .context("Archive symlink is missing its target")?
                .into_owned();
            let target = validate_root_relative_link_target(root, &entry_path, &target)?;
            ensure_parent_dirs_recorded(&entry_path, root, &mut seen_dirs, installed_files)?;
            pending_links.push(PendingRootLink::Symbolic {
                path: entry_path,
                target,
            });
            continue;
        }

        if entry_type.is_hard_link() {
            let target = entry
                .link_name()?
                .context("Archive hard link is missing its target")?
                .into_owned();
            let target = data_tar_entry_path(root, &target)?;
            ensure_parent_dirs_recorded(&entry_path, root, &mut seen_dirs, installed_files)?;
            pending_links.push(PendingRootLink::Hard {
                path: entry_path,
                target,
            });
            continue;
        }

        if !entry_type.is_file() {
            anyhow::bail!(
                "Unsupported special entry in package data.tar: {} ({entry_type:?})",
                entry_path.display()
            );
        }

        ensure_parent_dirs_recorded(&entry_path, root, &mut seen_dirs, installed_files)?;

        let mode = entry.header().mode()?;
        write_archive_regular_file(&mut entry, &entry_path, mode)?;
        extracted_regular_files.insert(entry_path.clone());
        installed_files.push(entry_path);
    }

    create_root_links(pending_links, &extracted_regular_files, installed_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tar::EntryType;

    fn archive_with_marker(name: &[u8], kind: EntryType, body: &[u8]) -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        let mut marker = tar::Header::new_gnu();
        // Preserve the exact spelling, including paths a builder would reject.
        marker.as_old_mut().name[..name.len()].copy_from_slice(name);
        marker.set_entry_type(kind);
        marker.set_size(body.len() as u64);
        marker.set_mode(0o755);
        marker.set_cksum();
        archive.append(&marker, body)?;

        let mut file = tar::Header::new_gnu();
        let contents = b"payload";
        file.set_size(contents.len() as u64);
        file.set_mode(0o644);
        archive.append_data(&mut file, "./control", contents.as_slice())?;
        Ok(archive.into_inner()?)
    }

    #[test]
    fn control_and_data_ignore_root_directory_metadata() -> Result<()> {
        for name in ["./", "."] {
            let archive = archive_with_marker(name.as_bytes(), EntryType::Directory, &[])?;
            let control = tempfile::tempdir()?;
            let root = tempfile::tempdir()?;
            for dir in [control.path(), root.path()] {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }

            extract_tar_stream(&mut archive.as_slice(), control.path())?;
            let mut files = ExtractedFiles::default();
            extract_tar_stream_to_root_at(root.path(), &mut archive.as_slice(), &mut files)?;
            for dir in [control.path(), root.path()] {
                assert_eq!(fs::metadata(dir)?.permissions().mode() & 0o7777, 0o700);
                assert_eq!(fs::read(dir.join("control"))?, b"payload");
            }
            assert_eq!(files.rollback_paths, [root.path().join("control")]);
            assert!(files.existing_directories.is_empty());
        }
        Ok(())
    }

    #[test]
    fn both_readers_reject_undecodable_names_before_publication() -> Result<()> {
        let archive = archive_with_marker(b"./pkg-\xff", EntryType::Regular, b"data")?;
        let root = tempfile::tempdir()?;
        let mut files = ExtractedFiles::default();
        for result in [
            extract_tar_stream(&mut archive.as_slice(), root.path()),
            extract_tar_stream_to_root_at(root.path(), &mut archive.as_slice(), &mut files),
        ] {
            let error = result.expect_err("invalid name");
            assert!(format!("{error:#}").contains("Archive path is not UTF-8"));
        }
        assert!(files.rollback_paths.is_empty());
        assert!(fs::read_dir(root.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn control_and_data_reject_invalid_root_entries() -> Result<()> {
        for (name, kind, body) in [
            ("./", EntryType::Regular, b"".as_slice()),
            (".", EntryType::Regular, b"data"),
            ("./", EntryType::Directory, b"data"),
            ("", EntryType::Directory, b""),
            ("/", EntryType::Directory, b""),
            ("../", EntryType::Directory, b""),
            ("./nested/../", EntryType::Directory, b""),
        ] {
            let archive = archive_with_marker(name.as_bytes(), kind, body)?;
            let root = tempfile::tempdir()?;
            let mut files = ExtractedFiles::default();
            extract_tar_stream(&mut archive.as_slice(), root.path()).expect_err(name);
            extract_tar_stream_to_root_at(root.path(), &mut archive.as_slice(), &mut files)
                .expect_err(name);
            assert!(files.rollback_paths.is_empty());
            assert!(files.existing_directories.is_empty());
            assert!(fs::read_dir(root.path())?.next().is_none());
        }
        Ok(())
    }
}
