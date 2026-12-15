//! Archive extraction, version preflight probing, and atomic pair installation.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use semver::Version;

use crate::cli::style;

/// Two bounded binaries plus tar headers and release documentation.
const MAX_UPDATE_DECOMPRESSED_BYTES: u64 = 130 * 1024 * 1024;

/// Cap on entry count: a release archive holds a wrapper dir plus binaries.
const MAX_UPDATE_ARCHIVE_ENTRIES: usize = 16;

/// Cap on a single extracted update binary.
const MAX_UPDATE_BINARY_BYTES: u64 = 64 * 1024 * 1024;

fn stage_update_binary(new_binary: &Path, destination: &Path) -> Result<tempfile::NamedTempFile> {
    let parent = destination
        .parent()
        .context("Current executable has no parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to stage update in {}", parent.display()))?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let mut source = options
        .open(new_binary)
        .with_context(|| format!("Failed to open update payload {}", new_binary.display()))?;
    anyhow::ensure!(
        source.metadata()?.is_file(),
        "Update payload is not a regular file"
    );
    std::io::copy(&mut source, staged.as_file_mut())
        .context("Failed to copy update payload into executable directory")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file_mut()
            .set_permissions(fs::Permissions::from_mode(0o755))
            .context("Failed to set updated binary permissions")?;
    }
    staged
        .as_file_mut()
        .sync_all()
        .context("Failed to sync updated binary")?;
    Ok(staged)
}

pub(super) fn persist_update_binary(
    staged: tempfile::NamedTempFile,
    destination: &Path,
) -> Result<()> {
    staged
        .persist(destination)
        .map_err(|error| error.error)
        .with_context(|| format!("Failed to replace {}", destination.display()))?;
    crate::core::safe_ops::sync_parent_directory_sync(destination)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn install_binary_atomically(new_binary: &Path, destination: &Path) -> Result<()> {
    persist_update_binary(stage_update_binary(new_binary, destination)?, destination)
}

pub(super) fn install_update_pair(cli: &Path, daemon: &Path, destination: &Path) -> Result<()> {
    install_update_pair_with(cli, daemon, destination, persist_update_binary)
}

pub(super) async fn install_checked_update_pair(
    cli: &Path,
    daemon: &Path,
    destination: &Path,
    version: &Version,
    probe_timeout: Duration,
) -> Result<()> {
    probe_update_binary(cli, "omg", version, probe_timeout).await?;
    probe_update_binary(daemon, "omgd", version, probe_timeout).await?;
    let cli = cli.to_path_buf();
    let daemon = daemon.to_path_buf();
    let destination = destination.to_path_buf();
    tokio::task::spawn_blocking(move || install_update_pair(&cli, &daemon, &destination))
        .await
        .context("Update installation worker panicked")?
}

async fn probe_update_binary(
    binary: &Path,
    name: &str,
    version: &Version,
    deadline: Duration,
) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    const OUTPUT_LIMIT: u64 = 4096;
    anyhow::ensure!(
        fs::symlink_metadata(binary)
            .with_context(|| format!("Missing {name} update candidate"))?
            .file_type()
            .is_file(),
        "{name} update candidate is not a regular file"
    );
    let mut command = tokio::process::Command::new(binary);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .with_context(|| format!("Failed to execute {name} version probe"))?;
    #[cfg(unix)]
    let probe_group = child.id().context("Version probe has no process ID")?;
    let stdout = child
        .stdout
        .take()
        .context("Missing version probe stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("Missing version probe stderr")?;
    let read_output = |stream: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>| async move {
        let mut bytes = Vec::new();
        stream
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .await?;
        anyhow::ensure!(
            bytes.len() <= OUTPUT_LIMIT as usize,
            "version probe output exceeds {OUTPUT_LIMIT} bytes"
        );
        Ok::<_, anyhow::Error>(bytes)
    };
    let probe = tokio::time::timeout(deadline, async {
        tokio::try_join!(
            read_output(Box::pin(stdout)),
            read_output(Box::pin(stderr)),
            wait_for_probe_exit_without_reaping(probe_group),
        )
    })
    .await
    .with_context(|| format!("{name} version probe timed out"))
    .and_then(std::convert::identity);
    let (stdout, stderr, ()) = match probe {
        Ok(result) => result,
        Err(error) => {
            // Kill the isolated group before reaping the leader. A candidate
            // may fork a helper which inherits the output pipes and otherwise
            // keeps the timed-out probe alive after its direct child exits.
            #[cfg(unix)]
            if probe_group_has_descendants(probe_group).await? {
                kill_probe_group(probe_group)?;
            } else {
                kill_probe_leader(probe_group)?;
            }
            child
                .wait()
                .await
                .with_context(|| format!("Failed to reap {name} version probe after {error:#}"))?;
            return Err(error);
        }
    };
    #[cfg(unix)]
    if probe_group_has_descendants(probe_group).await? {
        kill_probe_group(probe_group)?;
        child.wait().await.context("Failed to reap version probe")?;
        anyhow::bail!("{name} version probe left descendant processes running");
    }
    let status = child.wait().await.context("Failed to reap version probe")?;
    anyhow::ensure!(
        status.success(),
        "{name} version probe failed ({status}): {}",
        style::sanitize_terminal_text(&String::from_utf8_lossy(&stderr))
    );
    let expected = format!("{name} {version}");
    anyhow::ensure!(
        std::str::from_utf8(&stdout)?.trim() == expected,
        "Update candidate does not report {expected}"
    );
    Ok(())
}

#[cfg(unix)]
async fn wait_for_probe_exit_without_reaping(group: u32) -> Result<()> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

    let pid = i32::try_from(group)
        .ok()
        .and_then(Pid::from_raw)
        .context("Version probe process ID was invalid")?;
    tokio::task::spawn_blocking(move || {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .context("Failed to observe version probe exit without reaping")?
        .context("Version probe exit was not reported")?;
        Ok(())
    })
    .await
    .context("Version probe exit observer panicked")?
}

#[cfg(unix)]
async fn probe_group_has_descendants(group: u32) -> Result<bool> {
    let ps = if cfg!(target_os = "macos") {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    };
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new(ps)
            .args(["-eo", "pid=,pgid="])
            .output(),
    )
    .await
    .with_context(|| format!("Timed out running '{ps}' to inspect version probe process group"))?
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "Missing prerequisite '{ps}' required to verify version probe process group"
            )
        } else {
            anyhow::Error::new(err).context("Failed to inspect version probe process group")
        }
    })?;
    anyhow::ensure!(
        output.status.success(),
        "Process-group inspection failed with {}",
        output.status
    );
    for line in String::from_utf8(output.stdout)?.lines() {
        let mut fields = line.split_whitespace();
        let Some(pid) = fields.next() else { continue };
        let Some(pgid) = fields.next() else {
            continue;
        };
        let pid = pid.parse::<u32>().context("Invalid PID from ps")?;
        let pgid = pgid.parse::<u32>().context("Invalid PGID from ps")?;
        if pgid == group && pid != group {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn kill_probe_group(group: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;

    let group = i32::try_from(group).context("Version probe process ID exceeded i32")?;
    let group_pid = Pid::from_raw(group);
    match killpg(group_pid, Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to kill version probe group"),
    }
}

#[cfg(unix)]
fn kill_probe_leader(pid: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let pid = i32::try_from(pid).context("Version probe process ID exceeded i32")?;
    match kill(Pid::from_raw(pid), Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to kill version probe leader"),
    }
}

pub(super) fn extract_update_pair(
    bytes: &[u8],
    directory: &Path,
    archive_name: &str,
) -> Result<(PathBuf, PathBuf)> {
    let cli = extract_update_binary(bytes, directory, archive_name)?
        .context("Update archive did not contain an 'omg' binary")?;
    let daemon = cli.with_file_name("omgd");
    anyhow::ensure!(
        daemon.is_file(),
        "Update archive did not contain an 'omgd' binary; refusing a partial update"
    );
    Ok((cli, daemon))
}

// Two renames are not an atomic pair. Stage everything first and roll back
// reported I/O failures; never claim success with only one binary installed.
pub(super) fn install_update_pair_with(
    cli: &Path,
    daemon: &Path,
    destination: &Path,
    mut replace: impl FnMut(tempfile::NamedTempFile, &Path) -> Result<()>,
) -> Result<()> {
    let parent = destination.parent().context("Executable has no parent")?;
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let lock = options.open(parent.join(".omg-self-update.lock"))?;
    let metadata = lock.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Unsafe self-update lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(metadata.nlink() == 1, "Unsafe hard-linked self-update lock");
    }
    lock.try_lock()
        .context("Another self-update is in progress; retry when it finishes")?;
    // Keep the lock file: unlinking it would let another updater lock a new inode.
    let destinations = [
        destination.with_file_name("omgd"),
        destination.to_path_buf(),
    ];
    anyhow::ensure!(
        destinations[0] != destinations[1],
        "CLI and daemon destinations overlap"
    );
    let mut backups = Vec::new();
    for (index, path) in destinations.iter().enumerate() {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_file(),
                    "Refusing non-regular update destination {}",
                    path.display()
                );
                let backup = stage_update_binary(path, path)?;
                backup.as_file().set_permissions(metadata.permissions())?;
                backup.as_file().sync_all()?;
                backups.push(Some(backup));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && index == 0 => {
                backups.push(None);
            }
            Err(error) => {
                return Err(error).with_context(|| format!("Cannot back up {}", path.display()));
            }
        }
    }
    let staged = [
        stage_update_binary(daemon, &destinations[0])?,
        stage_update_binary(cli, &destinations[1])?,
    ];
    for (index, new_binary) in staged.into_iter().enumerate() {
        if let Err(error) = replace(new_binary, &destinations[index]) {
            let mut recovery_errors = Vec::new();
            for (path, backup) in destinations.iter().zip(backups) {
                let restored = match backup {
                    Some(backup) => match backup.persist(path) {
                        Ok(_) => crate::core::safe_ops::sync_parent_directory_sync(path),
                        Err(failed) => {
                            let reason = failed.error.to_string();
                            let retained = failed.file.keep().map(|(_, path)| path);
                            Err(anyhow::anyhow!("{reason}; recovery copy: {retained:?}"))
                        }
                    },
                    None => match fs::remove_file(path) {
                        Ok(()) => crate::core::safe_ops::sync_parent_directory_sync(path),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(error.into()),
                    },
                };
                if let Err(recovery) = restored {
                    recovery_errors.push(format!("{}: {recovery:#}", path.display()));
                }
            }
            if recovery_errors.is_empty() {
                return Err(error).context("Update failed; previous OMG binaries restored");
            }
            anyhow::bail!(
                "Update failed: {error:#}; rollback needs attention: {}",
                recovery_errors.join("; ")
            );
        }
    }
    Ok(())
}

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
    extract_dir: &Path,
    archive_name: &str,
) -> Result<Option<PathBuf>> {
    use std::io::Read as _;

    let wrapper: Option<PathBuf> = archive_name
        .strip_suffix(".tar.gz")
        .map(|stem| PathBuf::from(stem).join("omg"));
    let flat = PathBuf::from("omg");
    let daemon_wrapper = wrapper.as_ref().map(|path| path.with_file_name("omgd"));
    let daemon_flat = PathBuf::from("omgd");

    let cursor = std::io::Cursor::new(bytes);
    let decoder = flate2::read::MultiGzDecoder::new(cursor);
    let budgeted =
        crate::runtimes::common::BudgetedReader::new(decoder, MAX_UPDATE_DECOMPRESSED_BYTES);
    let mut archive = tar::Archive::new(budgeted);

    let mut found: Option<PathBuf> = None;
    let mut found_daemon: Option<PathBuf> = None;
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
