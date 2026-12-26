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

/// Minimal POSIX system PATH for isolated preflight probes and `ps`.
#[cfg(unix)]
const MINIMAL_PROBE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

#[cfg(all(unix, target_os = "macos"))]
const PS_PATH: &str = "/bin/ps";
#[cfg(all(unix, not(target_os = "macos")))]
const PS_PATH: &str = "/usr/bin/ps";

fn copy_bounded_update_binary(
    source: &mut impl std::io::Read,
    dest: &mut std::fs::File,
    max_bytes: u64,
) -> Result<u64> {
    use std::io::Read as _;

    let copied = std::io::copy(&mut source.take(max_bytes.saturating_add(1)), dest)
        .context("Failed to copy update payload into executable directory")?;
    anyhow::ensure!(
        copied <= max_bytes,
        "Update payload exceeds {max_bytes} byte limit"
    );
    Ok(copied)
}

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
        options.custom_flags(
            (nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_NONBLOCK
                | nix::fcntl::OFlag::O_CLOEXEC)
                .bits(),
        );
    }
    let mut source = options
        .open(new_binary)
        .with_context(|| format!("Failed to open update payload {}", new_binary.display()))?;
    anyhow::ensure!(
        source.metadata()?.is_file(),
        "Update payload is not a regular file"
    );
    copy_bounded_update_binary(&mut source, staged.as_file_mut(), MAX_UPDATE_BINARY_BYTES)?;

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
    #[cfg(unix)]
    command.env_clear().env("PATH", MINIMAL_PROBE_PATH);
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
        #[cfg(unix)]
        {
            tokio::try_join!(
                read_output(Box::pin(stdout)),
                read_output(Box::pin(stderr)),
                wait_for_probe_exit_without_reaping(probe_group),
            )
        }
        #[cfg(not(unix))]
        {
            let (out, err) =
                tokio::try_join!(read_output(Box::pin(stdout)), read_output(Box::pin(stderr)),)?;
            Ok::<_, anyhow::Error>((out, err, ()))
        }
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
            {
                kill_probe_group(probe_group)?;
                child.wait().await.with_context(|| {
                    format!("Failed to reap {name} version probe after {error:#}")
                })?;
            }
            #[cfg(not(unix))]
            {
                tokio::time::timeout(Duration::from_secs(2), child.kill())
                    .await
                    .with_context(|| {
                        format!("Timed out stopping {name} version probe after {error:#}")
                    })?
                    .with_context(|| {
                        format!("Failed to stop {name} version probe after {error:#}")
                    })?;
            }
            return Err(error);
        }
    };
    #[cfg(unix)]
    if let Err(error) = ensure_probe_group_empty(probe_group, name).await {
        kill_probe_group(probe_group)?;
        child.wait().await.context("Failed to reap version probe")?;
        return Err(error);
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
async fn ensure_probe_group_empty(group: u32, name: &str) -> Result<()> {
    ensure_probe_group_empty_with(PS_PATH, group, name).await
}

#[cfg(unix)]
async fn ensure_probe_group_empty_with(ps: &str, group: u32, name: &str) -> Result<()> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new(ps)
            .env_clear()
            .env("PATH", MINIMAL_PROBE_PATH)
            .args(["-eo", "pid=,pgid="])
            .kill_on_drop(true)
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
            anyhow::bail!("{name} version probe left descendant processes running");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn map_killpg_result(result: std::result::Result<(), nix::errno::Errno>) -> Result<()> {
    use nix::errno::Errno;

    match result {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        // On macOS, killpg(2) returns EPERM when the process group contains
        // only an exited/zombie leader awaiting wait(2) (Linux returns ESRCH).
        #[cfg(target_os = "macos")]
        Err(Errno::EPERM) => Ok(()),
        Err(error) => Err(error).context("Failed to kill version probe group"),
    }
}

#[cfg(unix)]
pub(super) fn kill_probe_group(group: u32) -> Result<()> {
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;

    let group = i32::try_from(group).context("Version probe process ID exceeded i32")?;
    let group_pid = Pid::from_raw(group);
    map_killpg_result(killpg(group_pid, Signal::SIGKILL))
}

pub(super) fn extract_update_pair_from_reader(
    reader: impl std::io::Read,
    directory: &Path,
    archive_name: &str,
) -> Result<(PathBuf, PathBuf)> {
    let (cli, daemon) = extract_update_binaries_from_reader(reader, directory, archive_name)?;
    let cli = cli.context("Update archive did not contain an 'omg' binary")?;
    let daemon = daemon
        .context("Update archive did not contain an 'omgd' binary; refusing a partial update")?;
    Ok((cli, daemon))
}

#[cfg(test)]
pub(super) fn extract_update_pair(
    bytes: &[u8],
    directory: &Path,
    archive_name: &str,
) -> Result<(PathBuf, PathBuf)> {
    extract_update_pair_from_reader(bytes, directory, archive_name)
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
            // A sync failure can follow a successful rename at the current index.
            for (path, backup) in destinations[..=index].iter().zip(backups) {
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
#[cfg(test)]
pub(super) fn extract_update_binaries(
    bytes: &[u8],
    extract_dir: &Path,
    archive_name: &str,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    extract_update_binaries_from_reader(bytes, extract_dir, archive_name)
}

fn extract_update_binaries_from_reader(
    reader: impl std::io::Read,
    extract_dir: &Path,
    archive_name: &str,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    let wrapper: Option<PathBuf> = archive_name
        .strip_suffix(".tar.gz")
        .map(|stem| PathBuf::from(stem).join("omg"));
    let flat = PathBuf::from("omg");
    let daemon_wrapper = wrapper.as_ref().map(|path| path.with_file_name("omgd"));
    let daemon_flat = PathBuf::from("omgd");

    let decoder = flate2::read::MultiGzDecoder::new(reader);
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
        if !wanted_cli && !wanted_daemon {
            continue;
        }
        anyhow::ensure!(
            entry.header().entry_type().is_file(),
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
        let parent = dest_path
            .parent()
            .context("Extracted update binary has no parent directory")?;
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
        let expected_size = entry.size();
        anyhow::ensure!(
            expected_size <= MAX_UPDATE_BINARY_BYTES,
            "Update binary exceeds the size bound"
        );
        let mut output = fs::File::create_new(&dest_path)
            .with_context(|| format!("Failed to stage update binary {}", dest_path.display()))?;
        let written = std::io::copy(&mut entry, &mut output)
            .context("Failed to extract update binary from archive")?;
        anyhow::ensure!(
            written == expected_size,
            "Incomplete update binary: {}",
            relative.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Preflight executes these private candidates before installation.
            // Normalize executable permissions without trusting archive modes.
            output
                .set_permissions(fs::Permissions::from_mode(0o755))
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
    Ok((found, found_daemon))
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_group_inspection_handles_missing_unexecutable_and_short_lines() {
        use std::os::unix::fs::PermissionsExt as _;

        let missing = ensure_probe_group_empty_with("/nonexistent-omg-ps", 999_999, "omg")
            .await
            .expect_err("missing ps must fail");
        assert!(missing.to_string().contains("Missing prerequisite"));

        let dir = tempfile::tempdir().expect("tempdir");
        let nonexec = dir.path().join("ps-nonexec");
        fs::write(&nonexec, b"#!/bin/sh\n").expect("write nonexec");
        fs::set_permissions(&nonexec, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let perm_err =
            ensure_probe_group_empty_with(nonexec.to_str().expect("utf8"), 999_999, "omg")
                .await
                .expect_err("unexecutable ps must fail");
        assert!(
            perm_err
                .to_string()
                .contains("Failed to inspect version probe process group")
        );

        let fake_ps = dir.path().join("ps-short");
        fs::write(&fake_ps, b"#!/bin/sh\nprintf '12345\\n999999 999999\\n'\n")
            .expect("write fake ps");
        fs::set_permissions(&fake_ps, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        ensure_probe_group_empty_with(fake_ps.to_str().expect("utf8"), 999_999, "omg")
            .await
            .expect("short ps line is skipped");
    }

    #[cfg(unix)]
    #[test]
    fn killpg_maps_unexpected_errno_to_error() {
        let err = map_killpg_result(Err(nix::errno::Errno::EINVAL)).expect_err("EINVAL must error");
        assert!(
            err.to_string()
                .contains("Failed to kill version probe group")
        );
    }

    #[test]
    fn install_pair_reports_backup_and_rollback_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = dir.path().join("cand-omg");
        let daemon = dir.path().join("cand-omgd");
        fs::write(&cli, b"new-cli").expect("write cli");
        fs::write(&daemon, b"new-daemon").expect("write daemon");

        // Missing primary destination fails during backup.
        let missing_dir = dir.path().join("missing");
        fs::create_dir(&missing_dir).expect("mkdir missing");
        let backup_err = install_update_pair_with(
            &cli,
            &daemon,
            &missing_dir.join("omg"),
            persist_update_binary,
        )
        .expect_err("missing omg destination must fail backup");
        assert!(backup_err.to_string().contains("Cannot back up"));

        // Missing daemon (`backup == None`) + failure before daemon is created hits NotFound rollback.
        let absent_dir = dir.path().join("absent-daemon");
        fs::create_dir(&absent_dir).expect("mkdir absent");
        fs::write(absent_dir.join("omg"), b"old-cli").expect("write old cli");
        let clean_rollback =
            install_update_pair_with(&cli, &daemon, &absent_dir.join("omg"), |_staged, _dest| {
                anyhow::bail!("simulated replace error")
            })
            .expect_err("replace failure must surface");
        assert!(
            clean_rollback
                .to_string()
                .contains("previous OMG binaries restored")
        );

        // Missing daemon (`backup == None`) + directory planted at daemon path causes remove_file error.
        let absent_dir_2 = dir.path().join("absent-daemon-dir");
        fs::create_dir(&absent_dir_2).expect("mkdir absent 2");
        fs::write(absent_dir_2.join("omg"), b"old-cli").expect("write old cli 2");
        let dir_err =
            install_update_pair_with(&cli, &daemon, &absent_dir_2.join("omg"), |_staged, dest| {
                fs::create_dir(dest).expect("plant blocking dir");
                anyhow::bail!("simulated replace error")
            })
            .expect_err("failed remove_file rollback must report attention");
        assert!(
            dir_err.to_string().contains("rollback needs attention"),
            "unexpected dir_err: {dir_err:#}"
        );

        // Existing daemon (`backup == Some`) + non-empty dir planted at daemon path fails persist rollback.
        let existing_dir = dir.path().join("existing-daemon");
        fs::create_dir(&existing_dir).expect("mkdir existing");
        fs::write(existing_dir.join("omg"), b"old-cli").expect("write old cli");
        fs::write(existing_dir.join("omgd"), b"old-daemon").expect("write old daemon");
        let persist_err =
            install_update_pair_with(&cli, &daemon, &existing_dir.join("omg"), |_staged, dest| {
                fs::remove_file(dest).expect("remove old daemon");
                fs::create_dir(dest).expect("create blocking dir");
                fs::write(dest.join("blocker"), b"x").expect("populate blocking dir");
                anyhow::bail!("simulated replace error")
            })
            .expect_err("failed persist rollback must report attention");
        assert!(persist_err.to_string().contains("rollback needs attention"));
    }

    #[test]
    fn extract_update_binaries_skips_curdir_entry() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut curdir = tar::Header::new_gnu();
        curdir.set_entry_type(tar::EntryType::Directory);
        curdir.set_size(0);
        curdir.set_mode(0o755);
        curdir.set_cksum();
        builder
            .append_data(&mut curdir, ".", std::io::empty())
            .expect("append curdir");
        for (name, body) in [("omg", b"cli" as &[u8]), ("omgd", b"daemon" as &[u8])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, name, body)
                .expect("append binary");
        }
        let gz =
            crate::cli::self_update::tests::gzip_bytes(&builder.into_inner().expect("tar bytes"));

        let dir = tempfile::tempdir().expect("tempdir");
        let (cli, daemon) =
            extract_update_binaries(&gz, dir.path(), "omg-v1.0.0.tar.gz").expect("extract");
        assert!(cli.is_some());
        assert!(daemon.is_some());
    }

    #[test]
    fn copy_bounded_update_binary_enforces_size_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut dest = tempfile::NamedTempFile::new_in(dir.path()).expect("temp dest");
        let mut small = std::io::Cursor::new(b"binary-bytes".to_vec());
        assert_eq!(
            copy_bounded_update_binary(&mut small, dest.as_file_mut(), 32).expect("small copy"),
            12
        );

        let mut dest_big = tempfile::NamedTempFile::new_in(dir.path()).expect("temp dest big");
        let mut oversized = std::io::Cursor::new(vec![b'x'; 33]);
        let err = copy_bounded_update_binary(&mut oversized, dest_big.as_file_mut(), 32)
            .expect_err("oversized payload must be rejected");
        assert!(err.to_string().contains("exceeds 32 byte limit"));
    }
}
