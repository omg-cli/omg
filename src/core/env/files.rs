use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::Path;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Symlinks {
    Follow,
    Refuse,
}

pub(crate) fn ensure_size_limit(size: u64, max_bytes: u64, kind: &str, path: &Path) -> Result<()> {
    anyhow::ensure!(
        size <= max_bytes,
        "{kind} exceeds the {max_bytes} byte limit: {}",
        path.display()
    );
    Ok(())
}

pub(crate) fn ensure_size(size: u64, kind: &str, path: &Path) -> Result<()> {
    ensure_size_limit(size, MAX_BYTES, kind, path)
}

fn require_regular_file(metadata: &fs::Metadata, kind: &str, path: &Path) -> Result<()> {
    anyhow::ensure!(
        metadata.is_file(),
        "Refusing to read {kind} that is not a regular file: {} (symlink or special file)",
        path.display()
    );
    Ok(())
}

fn map_open_error(
    result: std::io::Result<fs::File>,
    allow_missing: bool,
    kind: &str,
    path: &Path,
) -> Result<Option<fs::File>> {
    match result {
        Ok(file) => Ok(Some(file)),
        Err(error) if allow_missing && error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to open {kind} {} safely", path.display()))
        }
    }
}

fn open_bounded_regular_file(
    path: &Path,
    kind: &str,
    symlinks: Symlinks,
    allow_missing: bool,
) -> Result<Option<fs::File>> {
    let metadata = match symlinks {
        Symlinks::Follow => fs::metadata(path),
        Symlinks::Refuse => fs::symlink_metadata(path),
    };
    let metadata = match metadata {
        Ok(metadata) => metadata,
        Err(error) if allow_missing && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect {kind} {}", path.display()));
        }
    };
    require_regular_file(&metadata, kind, path)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = match symlinks {
            Symlinks::Follow => nix::libc::O_NONBLOCK,
            Symlinks::Refuse => nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW,
        };
        options.custom_flags(flags);
    }
    map_open_error(options.open(path), allow_missing, kind, path)?
        .map(|file| {
            let metadata = file.metadata()?;
            require_regular_file(&metadata, kind, path)?;
            Ok(file)
        })
        .transpose()
}

fn read_bounded_bytes(file: fs::File, max_bytes: u64, kind: &str, path: &Path) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    ensure_size_limit(metadata.len(), max_bytes, kind, path)?;

    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed to read {kind} {}", path.display()))?;
    ensure_size_limit(bytes.len() as u64, max_bytes, kind, path)?;
    Ok(bytes)
}

pub(crate) fn read_utf8(path: &Path, kind: &str, symlinks: Symlinks) -> Result<String> {
    let file = open_bounded_regular_file(path, kind, symlinks, false)?
        .expect("allow_missing=false always returns a file or error");
    let bytes = read_bounded_bytes(file, MAX_BYTES, kind, path)?;
    String::from_utf8(bytes).with_context(|| format!("{kind} is not UTF-8: {}", path.display()))
}

pub(crate) fn read_optional_utf8(
    path: &Path,
    kind: &str,
    max_bytes: u64,
) -> Result<Option<String>> {
    let Some(file) = open_bounded_regular_file(path, kind, Symlinks::Refuse, true)? else {
        return Ok(None);
    };
    let bytes = read_bounded_bytes(file, max_bytes, kind, path)?;
    String::from_utf8(bytes)
        .map(Some)
        .with_context(|| format!("{kind} is not UTF-8: {}", path.display()))
}

pub(crate) fn read_optional_regular_bytes(
    path: &Path,
    kind: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Cannot inspect {kind} {}", path.display()));
        }
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    read_bounded_bytes(file, max_bytes, kind, path).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_directories_and_invalid_text() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let error = read_utf8(directory.path(), "snapshot file", Symlinks::Refuse)
            .expect_err("a directory is not a snapshot");
        assert!(error.to_string().contains("not a regular file"));

        let path = directory.path().join("state.json");
        fs::write(&path, [0xff])?;
        let error = read_utf8(&path, "snapshot file", Symlinks::Refuse)
            .expect_err("snapshot files must be UTF-8");
        assert!(error.to_string().contains("not UTF-8"));
        Ok(())
    }

    #[test]
    fn read_optional_helpers_handle_missing_valid_non_file_and_oversized() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing.txt");
        assert_eq!(read_optional_utf8(&missing, "ignore file", 16)?, None);
        assert_eq!(read_optional_regular_bytes(&missing, "recipe", 16)?, None);
        assert_eq!(
            read_optional_regular_bytes(directory.path(), "recipe", 16)?,
            None
        );

        let small = directory.path().join("small.txt");
        fs::write(&small, "hello")?;
        assert_eq!(
            read_optional_utf8(&small, "ignore file", 16)?.as_deref(),
            Some("hello")
        );
        assert_eq!(
            read_optional_regular_bytes(&small, "recipe", 16)?.as_deref(),
            Some(b"hello".as_slice())
        );

        let big = directory.path().join("big.txt");
        fs::write(&big, "0123456789abcdefX")?;
        let err = read_optional_utf8(&big, "ignore file", 16)
            .expect_err("oversized file must be rejected");
        assert!(err.to_string().contains("exceeds the 16 byte limit"));
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn follows_symlinks_only_for_explicit_imports() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manifest = directory.path().join("manifest.json");
        let link = directory.path().join("linked.json");
        fs::write(&manifest, "{}")?;
        std::os::unix::fs::symlink(&manifest, &link)?;

        assert_eq!(
            read_utf8(&link, "migration manifest", Symlinks::Follow)?,
            "{}"
        );
        let error = read_utf8(&link, "snapshot index", Symlinks::Refuse)
            .expect_err("managed snapshot index must not follow the final link");
        assert!(error.to_string().contains("symlink"));
        Ok(())
    }

    #[test]
    fn map_open_error_handles_ok_missing_and_io_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sample.txt");
        fs::write(&path, "ok")?;

        let opened = map_open_error(fs::File::open(&path), false, "sample", &path)?;
        assert!(opened.is_some());

        let not_found = std::io::Error::new(std::io::ErrorKind::NotFound, "vanished");
        assert!(map_open_error(Err(not_found), true, "sample", &path)?.is_none());

        let not_found_required = std::io::Error::new(std::io::ErrorKind::NotFound, "vanished");
        let err = map_open_error(Err(not_found_required), false, "sample", &path)
            .expect_err("missing required file must fail");
        assert!(err.to_string().contains("Failed to open sample"));

        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let err = map_open_error(Err(denied), true, "sample", &path)
            .expect_err("non-NotFound error must fail even when allow_missing=true");
        assert!(err.to_string().contains("Failed to open sample"));
        Ok(())
    }
}
