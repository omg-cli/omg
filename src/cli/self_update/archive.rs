//! Extract the bounded CLI and daemon payloads from a release archive.

use anyhow::{Context, Result};
use std::fs;

pub(super) fn extract_update_pair(
    bytes: &[u8],
    directory: &std::path::Path,
    archive_name: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let cli = extract_update_binary(bytes, directory, archive_name)?
        .context("Update archive did not contain an 'omg' binary")?;
    let daemon = cli.with_file_name("omgd");
    anyhow::ensure!(
        daemon.is_file(),
        "Update archive did not contain an 'omgd' binary; refusing a partial update"
    );
    Ok((cli, daemon))
}

/// Two bounded binaries plus tar headers and release documentation.
const MAX_UPDATE_DECOMPRESSED_BYTES: u64 = 130 * 1024 * 1024;

/// Cap on entry count: a release archive holds a wrapper dir plus binaries.
const MAX_UPDATE_ARCHIVE_ENTRIES: usize = 16;

/// Cap on a single extracted update binary.
const MAX_UPDATE_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Extract only the `omg` and `omgd` binaries from a release archive.
///
/// CI wraps the payload in a directory named after the archive
/// (`omg-v1.2.3-x86_64-linux-debian/omg`); a flat root-level `omg` layout is
/// accepted as a fallback. Unlike a general extractor this allowlists those
/// two layouts and materializes only regular files: symlinks, hard links,
/// and special entries fail closed instead of being created, so a malicious
/// archive cannot stage link-traversal writes or plant entries outside the
/// temp dir, and the decompression budget stops bombs.
pub(super) fn extract_update_binary(
    bytes: &[u8],
    extract_dir: &std::path::Path,
    archive_name: &str,
) -> Result<Option<std::path::PathBuf>> {
    use std::io::Read as _;

    let wrapper: Option<std::path::PathBuf> = archive_name
        .strip_suffix(".tar.gz")
        .map(|stem| std::path::PathBuf::from(stem).join("omg"));
    let flat = std::path::PathBuf::from("omg");
    let daemon_wrapper = wrapper.as_ref().map(|path| path.with_file_name("omgd"));
    let daemon_flat = std::path::PathBuf::from("omgd");

    let cursor = std::io::Cursor::new(bytes);
    let decoder = flate2::read::MultiGzDecoder::new(cursor);
    let budgeted =
        crate::runtimes::common::BudgetedReader::new(decoder, MAX_UPDATE_DECOMPRESSED_BYTES);
    let mut archive = tar::Archive::new(budgeted);

    let mut found: Option<std::path::PathBuf> = None;
    let mut found_daemon: Option<std::path::PathBuf> = None;
    let mut entries = 0usize;
    for entry in archive.entries().context("Failed to read update archive")? {
        entries += 1;
        anyhow::ensure!(
            entries <= MAX_UPDATE_ARCHIVE_ENTRIES,
            "Update archive contains too many entries"
        );
        let mut entry = entry.context("Failed to read update archive entry")?;
        let path = entry.path().context("Update archive entry has no path")?;
        let Some(relative) = crate::core::archive::stripped_archive_path(&path, 0)
            .context("Unsafe path in update archive")?
        else {
            continue;
        };
        let wanted_cli = Some(&relative) == wrapper.as_ref() || relative == flat;
        let wanted_daemon = Some(&relative) == daemon_wrapper.as_ref() || relative == daemon_flat;
        let wanted = wanted_cli || wanted_daemon;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() && !wanted {
            continue;
        }
        if !wanted {
            // Documentation is ignored rather than published.
            continue;
        }
        anyhow::ensure!(
            entry_type.is_file(),
            "Update binary entry is not a regular file: {}",
            relative.display()
        );
        anyhow::ensure!(
            if wanted_cli {
                found.is_none()
            } else {
                found_daemon.is_none()
            },
            "Update archive contains a duplicate binary entry: {}",
            relative.display()
        );
        let dest_path = extract_dir.join(&relative);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let mut content = Vec::new();
        anyhow::ensure!(
            entry.size() <= MAX_UPDATE_BINARY_BYTES,
            "Update binary exceeds the size bound"
        );
        entry
            .read_to_end(&mut content)
            .context("Failed to read update binary from archive")?;
        anyhow::ensure!(
            u64::try_from(content.len()).is_ok_and(|len| len <= MAX_UPDATE_BINARY_BYTES),
            "Update binary exceeds the size bound"
        );
        fs::write(&dest_path, &content)
            .with_context(|| format!("Failed to stage update binary {}", dest_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Preflight executes these private candidates before installation.
            // Normalize executable permissions without trusting archive modes.
            fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o755))
                .context("Failed to make staged update binary executable")?;
        }
        if wanted_cli {
            found = Some(dest_path);
        } else {
            found_daemon = Some(dest_path);
        }
    }
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())
        .context("Failed to finalize update gzip archive")?;
    if let (Some(cli), Some(daemon)) = (&found, &found_daemon) {
        anyhow::ensure!(
            cli.parent() == daemon.parent(),
            "Update binaries use inconsistent archive layouts"
        );
    }
    Ok(found)
}
