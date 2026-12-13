//! Read, atomically publish and invalidate derived cache files.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::identity::health_identity;
use super::{LOCAL_CACHE_NAME, SYNC_CACHE_NAME};
use crate::core::paths;

pub(super) const MAX_DERIVED_CACHE_BYTES: u64 = 512 * 1024 * 1024;

// Bump the last byte for incompatible codec or record changes. A different
// filename namespace also keeps older OMG binaries from reading framed data.
const CACHE_HEADER: &[u8; 8] = b"OMGPDB\0\x01";
const MAX_PAYLOAD_BYTES: u64 = MAX_DERIVED_CACHE_BYTES - CACHE_HEADER.len() as u64;

/// Save cache to disk in binary format
pub(super) fn save_cache_to_disk<T: Serialize>(cache: &T, name: &str) -> Result<()> {
    save_cache_to_disk_in(cache, &paths::cache_dir(), name)
}

pub(super) fn open_package_cache_directory(path: &Path, create: bool) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
    use std::path::Component;

    anyhow::ensure!(
        path.is_absolute(),
        "Package cache directory must be absolute"
    );
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let owner = nix::unistd::geteuid().as_raw();
    let mut directory = fs::File::from(open("/", flags, Mode::empty())?);
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                let next = match openat(&directory, name, flags, Mode::empty()) {
                    Ok(next) => next,
                    Err(rustix::io::Errno::NOENT) if create => {
                        match mkdirat(&directory, name, Mode::RWXU) {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(error) => return Err(error.into()),
                        }
                        openat(&directory, name, flags, Mode::empty())?
                    }
                    Err(error) => return Err(error.into()),
                };
                let next = fs::File::from(next);
                let metadata = next.metadata()?;
                // Root-owned sticky temporary directories are safe ancestors,
                // but the cache itself must have an exclusive writer below them.
                let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
                anyhow::ensure!(
                    (metadata.uid() == owner || metadata.uid() == 0)
                        && (metadata.mode() & 0o022 == 0 || sticky_root),
                    "Package cache has an untrusted ancestor: {}",
                    path.display()
                );
                directory = next;
            }
            _ => anyhow::bail!("Package cache path must not traverse parent directories"),
        }
    }
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "Package cache must be owned by the effective user and not writable by others"
    );
    Ok(directory)
}

pub(super) fn save_cache_to_disk_in<T: Serialize>(
    cache: &T,
    cache_dir: &Path,
    name: &str,
) -> Result<()> {
    save_cache_with_limit(cache, cache_dir, name, MAX_DERIVED_CACHE_BYTES)
}

pub(super) fn save_cache_with_limit<T: Serialize>(
    cache: &T,
    cache_dir: &Path,
    name: &str,
    byte_limit: u64,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat, renameat};

    let directory = open_package_cache_directory(cache_dir, true)?;
    let data = bitcode::serialize(cache)?;
    anyhow::ensure!(
        (data.len() as u64).saturating_add(CACHE_HEADER.len() as u64) <= byte_limit,
        "Package cache exceeds size limit"
    );
    let temporary = format!(".{name}-{}.tmp", uuid::Uuid::new_v4());
    let mut file = fs::File::from(openat(
        &directory,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        file.write_all(CACHE_HEADER)?;
        file.write_all(&data)?;
        file.sync_all()?;
        renameat(&directory, &temporary, &directory, format!("{name}.bin"))?;
        directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        remove_temporary_package_cache(&directory, &temporary);
    }
    result
}

pub(super) fn remove_temporary_package_cache(directory: &fs::File, temporary: &str) {
    if let Err(error) = rustix::fs::unlinkat(directory, temporary, rustix::fs::AtFlags::empty())
        && error != rustix::io::Errno::NOENT
    {
        tracing::warn!("Failed to remove temporary package cache: {error}");
    }
}

pub(super) fn persist_cache_best_effort<T: Serialize>(cache: &T, name: &str) {
    if let Err(error) = save_cache_to_disk(cache, name) {
        tracing::warn!("Failed to persist {name} package cache: {error}");
    }
}

/// Load derived state only through the effective user's trusted cache directory.
pub(super) fn load_cache_from_disk<T: for<'de> Deserialize<'de>>(name: &str) -> Result<T> {
    load_cache_from_disk_in(&paths::cache_dir(), name)
}

pub(super) fn load_cache_from_disk_in<T: for<'de> Deserialize<'de>>(
    cache_dir: &Path,
    name: &str,
) -> Result<T> {
    use rustix::fs::{Mode, OFlags, openat};

    let directory = open_package_cache_directory(cache_dir, false)?;
    let file = fs::File::from(openat(
        &directory,
        format!("{name}.bin"),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let before = file.metadata()?;
    anyhow::ensure!(
        before.is_file()
            && before.uid() == nix::unistd::geteuid().as_raw()
            && before.mode() & 0o022 == 0
            && before.nlink() == 1,
        "Derived package cache must be a regular, singly linked file owned by the effective user and not writable by others"
    );
    anyhow::ensure!(
        before.len() <= MAX_DERIVED_CACHE_BYTES,
        "Package cache exceeds size limit"
    );
    let mut reader = &file;
    let mut header = [0; CACHE_HEADER.len()];
    reader
        .read_exact(&mut header)
        .context("Incomplete package cache header")?;
    anyhow::ensure!(&header == CACHE_HEADER, "Unsupported package cache format");
    let mut data = Vec::new();
    reader.take(MAX_PAYLOAD_BYTES + 1).read_to_end(&mut data)?;
    anyhow::ensure!(
        data.len() as u64 <= MAX_PAYLOAD_BYTES,
        "Package cache exceeds size limit"
    );
    anyhow::ensure!(
        health_identity(&before) == health_identity(&file.metadata()?),
        "Package cache changed while reading"
    );
    let cache: T = bitcode::deserialize(&data)?;
    Ok(cache)
}

pub(super) fn invalidate_derived_cache_files(cache_dir: &Path) -> Result<()> {
    for name in [
        SYNC_CACHE_NAME,
        "sync_db_source_v5",
        "sync_db_source_v4",
        "sync_db_source_v3",
        "sync_db_source_v2",
        LOCAL_CACHE_NAME,
        "local_db_source_v6",
        "local_db_source_v5",
        "local_db_source_v4",
        "local_db_source_v3",
        "local_db_source_v2",
        "sync_db_source_v1",
        "local_db_source_v1",
        "sync_db",
        "local_db_rdeps",
        "local_db",
    ] {
        remove_cache_file(&cache_dir.join(format!("{name}.bin")))?;
    }
    Ok(())
}

pub(super) fn remove_cache_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("Failed to remove package cache file {}", path.display())),
    }
}
