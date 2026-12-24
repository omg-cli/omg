//! Shared archive path validation.

use anyhow::Result;
use std::path::{Path, PathBuf};

const MAX_ARCHIVE_PATH_BYTES: usize = 4096;
const MAX_ARCHIVE_PATH_DEPTH: usize = 64;

pub(crate) fn stripped_archive_path(
    path: &Path,
    strip_components: usize,
) -> Result<Option<PathBuf>> {
    let raw = path.as_os_str();
    anyhow::ensure!(
        raw.len() <= MAX_ARCHIVE_PATH_BYTES,
        "Archive path exceeds {MAX_ARCHIVE_PATH_BYTES} byte limit"
    );
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        anyhow::ensure!(
            !raw.as_bytes().contains(&0),
            "Archive path contains NUL byte"
        );
    }
    #[cfg(not(unix))]
    {
        anyhow::ensure!(
            !path.to_string_lossy().contains('\0'),
            "Archive path contains NUL byte"
        );
    }

    let mut stripped = PathBuf::new();
    let mut remaining = strip_components;
    let mut depth: usize = 0;
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) if remaining > 0 => remaining -= 1,
            std::path::Component::Normal(value) => {
                depth += 1;
                anyhow::ensure!(
                    depth <= MAX_ARCHIVE_PATH_DEPTH,
                    "Archive path exceeds {MAX_ARCHIVE_PATH_DEPTH} component depth limit: {}",
                    path.display()
                );
                stripped.push(value);
            }
            std::path::Component::CurDir => {}
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::ParentDir => {
                anyhow::bail!("Unsafe path in archive: {}", path.display());
            }
        }
    }

    Ok((!stripped.as_os_str().is_empty()).then_some(stripped))
}

#[cfg(test)]
mod tests {
    use super::stripped_archive_path;
    use std::path::{Path, PathBuf};

    #[test]
    fn archive_paths_are_stripped_without_changing_containment() -> anyhow::Result<()> {
        assert_eq!(
            stripped_archive_path(Path::new("runtime/bin/tool"), 1)?,
            Some(PathBuf::from("bin/tool"))
        );
        assert_eq!(stripped_archive_path(Path::new("runtime"), 1)?, None);
        assert_eq!(
            stripped_archive_path(Path::new("./runtime/./bin"), 1)?,
            Some(PathBuf::from("bin"))
        );
        Ok(())
    }

    #[test]
    fn archive_paths_reject_absolute_and_parent_components() {
        for path in ["../escape", "runtime/../../escape", "/absolute/path"] {
            assert!(stripped_archive_path(Path::new(path), 1).is_err(), "{path}");
        }
    }

    #[test]
    fn archive_paths_reject_nul_oversized_and_deep_paths() {
        assert!(stripped_archive_path(Path::new("a\0b"), 0).is_err());
        let deep = vec!["dir"; 70].join("/");
        assert!(stripped_archive_path(Path::new(&deep), 0).is_err());
        let long = "a".repeat(5000);
        assert!(stripped_archive_path(Path::new(&long), 0).is_err());
    }
}
