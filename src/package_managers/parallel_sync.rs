//! Parallel package-database synchronization with bounded mirror selection.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use reqwest::Client;
use std::os::unix::fs::PermissionsExt;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};
use crate::core::{http::download_client, paths};

const STAGING_WRITE_BUFFER_BYTES: usize = 256 * 1024;

async fn begin_same_dir_temp(dest: &Path) -> Result<(std::fs::File, tempfile::TempPath)> {
    let parent = dest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&parent).with_context(|| {
            format!("Failed to create download directory: {}", parent.display())
        })?;
        tempfile::Builder::new()
            .prefix(".download-")
            .tempfile_in(&parent)
            .with_context(|| {
                format!(
                    "Failed to create temporary download in {}",
                    parent.display()
                )
            })
            .map(tempfile::NamedTempFile::into_parts)
    })
    .await
    .context("Temporary download creation task failed")?
}

async fn persist_same_dir_temp(
    file: File,
    temporary_path: tempfile::TempPath,
    dest: &Path,
    modified: Option<SystemTime>,
) -> Result<()> {
    let std_file = file.into_std().await;
    let dest = dest.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if let Some(time) = modified {
            std_file
                .set_modified(time)
                .context("Failed to set database timestamp")?;
        }
        drop(std_file);
        // Ephemeral `.omg-sync-*` staging files do not need per-file or
        // staging-directory fsyncs; durability is enforced when
        // `publish_under_lock` atomically renames into the live sync directory.
        temporary_path
            .persist(&dest)
            .map_err(|error| error.error)
            .with_context(|| format!("Failed to persist download at {}", dest.display()))?;
        Ok(())
    })
    .await
    .context("Temporary download persistence task failed")?
}

fn signature_path_for(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(".sig");
    PathBuf::from(path)
}

fn append_url_path(url: &str, suffix: &str) -> String {
    let (path, parameters) = url.split_at(url.find(['?', '#']).unwrap_or(url.len()));
    format!("{}{suffix}{parameters}", path.trim_end_matches('/'))
}

const MAX_RETRIES: u32 = 3;
const INITIAL_BACKOFF_MS: u64 = 100;
const MAX_SYNC_DB_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SYNC_SIGNATURE_BYTES: u64 = 1024 * 1024;
const MIRROR_RACE_TIMEOUT_MS: u64 = 2000;
const MAX_MIRRORS_PER_REPO: usize = 5;
const MAX_PARALLEL_REPO_SYNCS: usize = 4;
async fn race_mirrors(client: &Client, urls: &[String]) -> Option<usize> {
    use futures::future::select_all;

    if urls.is_empty() {
        return None;
    }
    if urls.len() == 1 {
        return Some(0);
    }

    let futures: Vec<_> = urls
        .iter()
        .enumerate()
        .map(|(idx, url)| {
            Box::pin(async move {
                let result = tokio::time::timeout(
                    Duration::from_millis(MIRROR_RACE_TIMEOUT_MS),
                    client.head(url).send(),
                )
                .await;
                match result {
                    Ok(Ok(resp)) if resp.status() == reqwest::StatusCode::OK => Some(idx),
                    _ => None,
                }
            })
        })
        .collect();

    let mut remaining = futures;
    while !remaining.is_empty() {
        let (result, _idx, rest) = select_all(remaining).await;
        if let Some(winner_idx) = result {
            return Some(winner_idx);
        }
        remaining = rest;
    }

    Some(0)
}

async fn download_response_to_dest(
    mut response: reqwest::Response,
    dest: &Path,
    byte_limit: u64,
    artifact: &str,
    progress: Option<&ProgressTask>,
) -> Result<()> {
    if let Some(length) = response.content_length() {
        anyhow::ensure!(
            length <= byte_limit,
            "{artifact} declares {length} bytes, exceeding the {byte_limit}-byte limit"
        );
    }

    let (std_file, temporary_path) = begin_same_dir_temp(dest).await?;
    let mut writer = BufWriter::with_capacity(STAGING_WRITE_BUFFER_BYTES, File::from_std(std_file));
    let mut downloaded = 0_u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        downloaded = downloaded
            .checked_add(u64::try_from(chunk.len()).context("Download chunk is too large")?)
            .with_context(|| format!("{artifact} byte count overflowed"))?;
        anyhow::ensure!(
            downloaded <= byte_limit,
            "{artifact} exceeded the {byte_limit}-byte limit"
        );
        writer
            .write_all(&chunk)
            .await
            .context("Write error during download")?;
        if let Some(task) = progress {
            task.set_position(downloaded);
        }
    }
    anyhow::ensure!(downloaded > 0, "{artifact} was empty");
    writer.flush().await.context("Failed to flush download")?;
    let modified = response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|value| httpdate::parse_http_date(value.to_str().ok()?).ok())
        .filter(|time| *time <= SystemTime::now());
    persist_same_dir_temp(writer.into_inner(), temporary_path, dest, modified).await
}

async fn stage_unchanged_database(live: &Path, staged: &Path, modified: SystemTime) -> Result<()> {
    // The live entry can change while waiting for a conditional HTTP response.
    let source = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(live)
        .await?;
    let metadata = source.metadata().await?;
    anyhow::ensure!(
        metadata.is_file() && metadata.modified()? == modified,
        "Live database changed before staging: {}",
        live.display()
    );
    let mut source = source.take(MAX_SYNC_DB_BYTES + 1);
    let (std_file, temporary_path) = begin_same_dir_temp(staged).await?;
    let mut writer = BufWriter::with_capacity(STAGING_WRITE_BUFFER_BYTES, File::from_std(std_file));
    let copied = tokio::io::copy(&mut source, &mut writer).await?;
    anyhow::ensure!(
        copied == metadata.len() && (1..=MAX_SYNC_DB_BYTES).contains(&copied),
        "Invalid live database length: {copied}"
    );
    writer
        .flush()
        .await
        .context("Failed to flush staged database")?;
    // A 304 must not advance the next If-Modified-Since to the local copy time.
    persist_same_dir_temp(writer.into_inner(), temporary_path, staged, Some(modified)).await
}

fn is_retryable_transfer_error(error: &anyhow::Error) -> bool {
    error.chain().any(|source| {
        source.downcast_ref::<reqwest::Error>().is_some_and(|err| {
            crate::core::http::is_retryable_error(err) || err.is_body() || err.is_decode()
        })
    })
}

enum SignatureDownloadOutcome {
    Ok,
    Retryable(anyhow::Error),
    NextMirror(anyhow::Error),
}

async fn download_database_signature_once(
    client: &Client,
    database_url: &str,
    staged_signature: &Path,
    live_signature: &Path,
    siglevel: alpm::SigLevel,
) -> SignatureDownloadOutcome {
    match tokio::fs::remove_file(staged_signature).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return SignatureDownloadOutcome::NextMirror(
                anyhow::Error::new(error).context("Failed to clear a staged database signature"),
            );
        }
    }
    if !siglevel.contains(alpm::SigLevel::DATABASE) {
        return SignatureDownloadOutcome::Ok;
    }

    let signature_url = append_url_path(database_url, ".sig");
    let safe_url = crate::core::http::redact_url(&signature_url);
    let response = match client
        .get(&signature_url)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(error) => {
            let error = error.without_url();
            let retryable = crate::core::http::is_retryable_error(&error);
            let wrapped = anyhow::Error::new(error).context(format!(
                "Failed to download database signature from {safe_url}"
            ));
            return if retryable {
                SignatureDownloadOutcome::Retryable(wrapped)
            } else {
                SignatureDownloadOutcome::NextMirror(wrapped)
            };
        }
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND
        && siglevel.contains(alpm::SigLevel::DATABASE_OPTIONAL)
    {
        // A missing optional signature must not downgrade a signed repository.
        match live_entry_metadata_async(live_signature).await {
            Ok(None) => return SignatureDownloadOutcome::Ok,
            Ok(Some(_)) => {
                return SignatureDownloadOutcome::NextMirror(anyhow::anyhow!(
                    "Mirror {safe_url} served no database signature, but {} already exists; \
                     refusing to downgrade this repository to an unsigned database. \
                     Fix the mirror, or delete that signature file to accept unsigned databases.",
                    live_signature.display()
                ));
            }
            Err(error) => return SignatureDownloadOutcome::NextMirror(error),
        }
    }
    if crate::core::http::is_retryable_status(response.status()) {
        return SignatureDownloadOutcome::Retryable(anyhow::anyhow!(
            "HTTP {} while downloading database signature from {safe_url}",
            response.status()
        ));
    }
    if response.status() != reqwest::StatusCode::OK {
        return SignatureDownloadOutcome::NextMirror(anyhow::anyhow!(
            "HTTP {} while downloading database signature from {safe_url}",
            response.status()
        ));
    }
    match download_response_to_dest(
        response,
        staged_signature,
        MAX_SYNC_SIGNATURE_BYTES,
        "Package database signature",
        None,
    )
    .await
    {
        Ok(()) => SignatureDownloadOutcome::Ok,
        Err(error) if is_retryable_transfer_error(&error) => {
            SignatureDownloadOutcome::Retryable(error)
        }
        Err(error) => SignatureDownloadOutcome::NextMirror(error),
    }
}

async fn download_database_signature(
    client: &Client,
    database_url: &str,
    staged_signature: &Path,
    live_signature: &Path,
    siglevel: alpm::SigLevel,
) -> Result<()> {
    let mut last_error = None;
    for retry in 0..MAX_RETRIES {
        if retry > 0 {
            let backoff = crate::core::http::retry_backoff(
                Duration::from_millis(INITIAL_BACKOFF_MS),
                retry - 1,
            );
            tokio::time::sleep(backoff).await;
        }
        match download_database_signature_once(
            client,
            database_url,
            staged_signature,
            live_signature,
            siglevel,
        )
        .await
        {
            SignatureDownloadOutcome::Ok => return Ok(()),
            SignatureDownloadOutcome::Retryable(error) => last_error = Some(error),
            SignatureDownloadOutcome::NextMirror(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Failed to download database signature")))
}

async fn download_db(
    client: &Client,
    urls: Vec<String>,
    staged_dest: &Path,
    staged_signature: &Path,
    live_dest: &Path,
    siglevel: alpm::SigLevel,
    task: &ProgressTask,
) -> Result<()> {
    let result = download_db_inner(
        client,
        urls,
        staged_dest,
        staged_signature,
        live_dest,
        siglevel,
        task,
    )
    .await;
    task.finish(if result.is_ok() {
        Outcome::Done
    } else {
        Outcome::Failed
    });
    result
}

async fn download_db_inner(
    client: &Client,
    mut urls: Vec<String>,
    staged_dest: &Path,
    staged_signature: &Path,
    live_dest: &Path,
    siglevel: alpm::SigLevel,
    task: &ProgressTask,
) -> Result<()> {
    let live_signature = signature_path_for(live_dest);

    // Publication replaces the entry itself. Never reuse a symlink target on a 304.
    let existing_mtime = tokio::fs::symlink_metadata(live_dest)
        .await
        .ok()
        .filter(|meta| meta.is_file() && (1..=MAX_SYNC_DB_BYTES).contains(&meta.len()))
        .and_then(|meta| meta.modified().ok())
        .filter(|time| (UNIX_EPOCH..=SystemTime::now()).contains(time));

    if existing_mtime.is_none() && urls.len() > 1 {
        task.set_message("racing mirrors...");
        let probe_count = urls.len().min(MAX_MIRRORS_PER_REPO);
        if let Some(fastest_idx) = race_mirrors(client, &urls[..probe_count]).await {
            urls[..=fastest_idx].rotate_right(1);
        }
    }

    let mut last_error = None;

    for (mirror_idx, url) in urls.iter().enumerate() {
        let safe_url = crate::core::http::redact_url(url);
        if mirror_idx > 0 {
            task.set_message(&format!("mirror {}", mirror_idx + 1));
        }

        for retry in 0..MAX_RETRIES {
            if retry > 0 {
                let backoff = crate::core::http::retry_backoff(
                    Duration::from_millis(INITIAL_BACKOFF_MS),
                    retry - 1,
                );
                task.set_message(&format!("retry {retry}"));
                tokio::time::sleep(backoff).await;
            }

            let mut req = client
                .get(url)
                .header(reqwest::header::ACCEPT_ENCODING, "identity");
            if let Some(mtime) = existing_mtime {
                req = req.header(
                    reqwest::header::IF_MODIFIED_SINCE,
                    httpdate::fmt_http_date(mtime),
                );
            }

            let response = match req.send().await {
                Ok(resp) => resp,
                Err(e) => {
                    let e = e.without_url();
                    last_error = Some(anyhow::anyhow!("Failed to connect to {safe_url}: {e}"));
                    if crate::core::http::is_retryable_error(&e) {
                        continue;
                    }
                    break;
                }
            };

            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                let Some(mtime) = existing_mtime else {
                    last_error = Some(anyhow::anyhow!("Unexpected HTTP 304 from {safe_url}"));
                    break;
                };
                stage_unchanged_database(live_dest, staged_dest, mtime)
                    .await
                    .with_context(|| {
                        format!("Failed to stage unchanged database {}", live_dest.display())
                    })?;
                match download_database_signature(
                    client,
                    url,
                    staged_signature,
                    &live_signature,
                    siglevel,
                )
                .await
                {
                    Ok(()) => return Ok(()),
                    Err(error) => {
                        last_error = Some(error);
                        break;
                    }
                }
            }

            if crate::core::http::is_retryable_status(response.status()) {
                last_error = Some(anyhow::anyhow!("HTTP {}: {safe_url}", response.status()));
                continue;
            }

            if response.status() != reqwest::StatusCode::OK {
                last_error = Some(anyhow::anyhow!("HTTP {}: {safe_url}", response.status()));
                break;
            }

            task.set_position(0);
            task.set_total(response.content_length());

            if let Err(error) = download_response_to_dest(
                response,
                staged_dest,
                MAX_SYNC_DB_BYTES,
                "Package database",
                Some(task),
            )
            .await
            {
                let retryable = is_retryable_transfer_error(&error);
                last_error = Some(error);
                if retryable {
                    continue;
                }
                break;
            }
            if let Err(error) = download_database_signature(
                client,
                url,
                staged_signature,
                &live_signature,
                siglevel,
            )
            .await
            {
                last_error = Some(error);
                break;
            }

            return Ok(());
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No mirrors available")))
}

struct StagedFile {
    staged: PathBuf,
    destination: PathBuf,
    publish: bool,
}

struct DatabasePublication {
    staged: PathBuf,
    destination: PathBuf,
    publish: bool,
    backup: Option<PathBuf>,
    published: bool,
}

fn rollback_database_publication(
    publications: &mut [DatabasePublication],
    staging: &mut tempfile::TempDir,
) -> Vec<String> {
    let mut errors = Vec::new();
    for publication in publications.iter_mut().rev() {
        if publication.published && publication.publish {
            let result = if publication.backup.is_some() {
                rustix::fs::linkat(
                    rustix::fs::CWD,
                    &publication.destination,
                    rustix::fs::CWD,
                    &publication.staged,
                    rustix::fs::AtFlags::empty(),
                )
                .map_err(std::io::Error::from)
            } else {
                std::fs::rename(&publication.destination, &publication.staged)
            };
            if let Err(error) = result {
                errors.push(format!(
                    "failed to withdraw {}: {error}",
                    publication.destination.display()
                ));
            }
        }
        if let Some(backup) = &publication.backup
            && let Err(error) = std::fs::rename(backup, &publication.destination)
        {
            errors.push(format!(
                "failed to restore {}: {error}",
                publication.destination.display()
            ));
        }
    }
    for publication in publications.iter() {
        if (publication.backup.is_some() || (publication.published && publication.publish))
            && let Err(error) =
                crate::core::safe_ops::sync_parent_directory_sync(&publication.destination)
        {
            errors.push(format!(
                "failed to sync rollback for {}: {error}",
                publication.destination.display()
            ));
        }
    }
    if !errors.is_empty() {
        staging.disable_cleanup(true);
        errors.push(format!(
            "Recovery files retained at {}",
            staging.path().display()
        ));
    }
    errors
}

#[cfg(test)]
fn commit_staged_databases(
    databases: &[(PathBuf, PathBuf)],
    failed_downloads: usize,
    staging: &mut tempfile::TempDir,
) -> Result<()> {
    let files = databases
        .iter()
        .map(|(staged, destination)| StagedFile {
            staged: staged.clone(),
            destination: destination.clone(),
            publish: true,
        })
        .collect::<Vec<_>>();
    let database_root = databases
        .first()
        .expect("nonempty database fixture")
        .1
        .parent()
        .expect("database fixture parent");
    commit_staged_files(&files, failed_downloads, database_root, staging)
}

type LiveFileStamp = Option<crate::package_managers::types::FileStamp>;

fn live_entry_metadata(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

async fn live_entry_metadata_async(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

fn observe_live_file_stamps(paths: &[PathBuf]) -> Result<Vec<LiveFileStamp>> {
    paths
        .iter()
        .map(|path| {
            Ok(live_entry_metadata(path)?
                .as_ref()
                .map(crate::package_managers::types::FileStamp::from_metadata))
        })
        .collect()
}

#[cfg(test)]
fn commit_staged_files(
    files: &[StagedFile],
    failed_downloads: usize,
    database_root: &Path,
    staging: &mut tempfile::TempDir,
) -> Result<()> {
    commit_staged_files_checked(files, failed_downloads, database_root, staging, None)
}

fn commit_staged_files_checked(
    files: &[StagedFile],
    failed_downloads: usize,
    database_root: &Path,
    staging: &mut tempfile::TempDir,
    expected_live_stamps: Option<&[LiveFileStamp]>,
) -> Result<()> {
    anyhow::ensure!(
        failed_downloads == 0,
        "Failed to sync {failed_downloads} database(s); live databases were left unchanged"
    );

    let root = paths::pacman_root_result()?;
    let mut alpm = crate::package_managers::alpm_ops::open_alpm_at(&root, database_root)
        .context("Failed to initialize package database writer")?;
    crate::package_managers::alpm_ops::check_database_lock(database_root)?;
    alpm.trans_init(alpm::TransFlag::empty()).with_context(|| {
        format!(
            "Failed to acquire package database lock in {}",
            database_root.display()
        )
    })?;
    let publication = publish_under_lock(files, staging, expected_live_stamps);
    let release = alpm
        .trans_release()
        .context("Failed to release package database lock");
    publication.and(release)
}

fn publish_under_lock(
    files: &[StagedFile],
    staging: &mut tempfile::TempDir,
    expected_live_stamps: Option<&[LiveFileStamp]>,
) -> Result<()> {
    if let Some(expected) = expected_live_stamps {
        let dest_paths: Vec<PathBuf> = files.iter().map(|f| f.destination.clone()).collect();
        let current = observe_live_file_stamps(&dest_paths)?;
        if current != expected {
            anyhow::bail!(
                "Package databases changed concurrently while downloading; refusing to publish stale view"
            );
        }
    }
    let mut publications = files
        .iter()
        .map(|file| DatabasePublication {
            staged: file.staged.clone(),
            destination: file.destination.clone(),
            publish: file.publish,
            backup: None,
            published: false,
        })
        .collect::<Vec<_>>();

    for publication in &publications {
        if !publication.publish {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&publication.staged)
            .with_context(|| format!("Missing staged database {}", publication.staged.display()))?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "Staged database is not a regular file: {}",
            publication.staged.display()
        );
        // tempfile stages are created 0600; pacman publishes sync databases
        // 0644, and unprivileged readers (omg update/outdated) must be able
        // to parse them after an elevated sync.
        std::fs::set_permissions(&publication.staged, std::fs::Permissions::from_mode(0o644))
            .with_context(|| {
                format!(
                    "Failed to set world-readable mode on staged database {}",
                    publication.staged.display()
                )
            })?;
    }

    for index in 0..publications.len() {
        match std::fs::symlink_metadata(&publications[index].destination) {
            Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {}
            Ok(_) => {
                let rollback_errors = rollback_database_publication(&mut publications, staging);
                anyhow::bail!(
                    "Refusing to replace database path that is not a file or symlink: {}; rollback errors: {}",
                    publications[index].destination.display(),
                    rollback_errors.join("; ")
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                let rollback_errors = rollback_database_publication(&mut publications, staging);
                anyhow::bail!(
                    "Failed to inspect live database {}: {error}; rollback errors: {}",
                    publications[index].destination.display(),
                    rollback_errors.join("; ")
                );
            }
        }
        let backup = publications[index]
            .staged
            .with_extension(format!("omg-backup-{index}"));
        if !publications[index].publish {
            // This entry is not being replaced (a repository served no database
            // signature). Leave the live file untouched: deleting it would let
            // a mirror strip a signature that is already installed.
            continue;
        }
        if let Err(error) = rustix::fs::linkat(
            rustix::fs::CWD,
            &publications[index].destination,
            rustix::fs::CWD,
            &backup,
            rustix::fs::AtFlags::empty(),
        ) {
            let rollback_errors = rollback_database_publication(&mut publications, staging);
            anyhow::bail!(
                "Failed to stage live database {} for replacement: {error}; rollback errors: {}",
                publications[index].destination.display(),
                rollback_errors.join("; ")
            );
        }
        publications[index].backup = Some(backup);
    }

    for index in 0..publications.len() {
        let publication = &publications[index];
        let result = if publication.publish {
            std::fs::rename(&publication.staged, &publication.destination)
        } else {
            // Not published: the live entry is intentionally left as-is (see
            // the backup loop), so there is nothing to do.
            Ok(())
        };
        if let Err(error) = result {
            let failed_destination = publications[index].destination.display().to_string();
            let rollback_errors = rollback_database_publication(&mut publications, staging);
            anyhow::bail!(
                "Failed to publish staged package database to {failed_destination}: {error}; rollback errors: {}",
                rollback_errors.join("; ")
            );
        }
        publications[index].published = true;
    }

    // Make the complete new set durable while rollback copies still exist.
    // Deduplicate parent directories so we fsync each directory once instead of
    // once per published file. If a directory sync fails, restore every previous
    // database before the staging directory (which owns the backups) is dropped.
    let mut synced_dirs = std::collections::HashSet::with_capacity(2);
    for index in 0..publications.len() {
        let parent = publications[index]
            .destination
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        if !synced_dirs.insert(parent.to_path_buf()) {
            continue;
        }
        if let Err(error) =
            crate::core::safe_ops::sync_parent_directory_sync(&publications[index].destination)
        {
            let failed_destination = publications[index].destination.display().to_string();
            let rollback_errors = rollback_database_publication(&mut publications, staging);
            anyhow::bail!(
                "Failed to sync published package database {failed_destination}: {error}; rollback errors: {}",
                rollback_errors.join("; ")
            );
        }
    }

    // Backup removal is cleanup after a durable commit. A stale backup in the
    // staging directory must not turn a successful publication into a false
    // transaction failure; TempDir cleanup gets another chance to remove it.
    for publication in &publications {
        if let Some(backup) = &publication.backup
            && let Err(error) = std::fs::remove_file(backup)
        {
            tracing::warn!(
                "Failed to remove database backup {} after commit: {error}",
                backup.display()
            );
        }
    }
    Ok(())
}

use crate::package_managers::alpm_ops::enforce_required_database_signature;

fn effective_database_siglevel(
    default: alpm::SigLevel,
    configured: Option<&str>,
    require_pgp: bool,
) -> Result<alpm::SigLevel> {
    let siglevel = crate::package_managers::alpm_ops::repository_siglevel(default, configured)?;
    Ok(enforce_required_database_signature(siglevel, require_pgp))
}

fn verify_staged_databases(
    staged_database_root: &Path,
    config: &crate::core::pacman_conf::PacmanConfig,
) -> Result<()> {
    let require_pgp = crate::core::security::SecurityPolicy::load_current()?.require_pgp;
    verify_staged_databases_with_policy(staged_database_root, config, require_pgp)
}

fn verify_staged_databases_with_policy(
    staged_database_root: &Path,
    config: &crate::core::pacman_conf::PacmanConfig,
    require_pgp: bool,
) -> Result<()> {
    let root = paths::pacman_root_result()?;
    let mut alpm = crate::package_managers::alpm_ops::open_alpm_at(&root, staged_database_root)
        .context("Failed to initialize staged database verifier")?;
    crate::package_managers::alpm_ops::configure_signature_verification(&mut alpm, config)?;
    let policy = crate::package_managers::alpm_ops::signature_policy(config)?;

    for repo in config.repos.iter().filter(|repo| {
        repo.usage
            .contains(crate::core::pacman_conf::RepoUsage::SYNC)
    }) {
        let siglevel =
            effective_database_siglevel(policy.default, repo.sig_level.as_deref(), require_pgp)?;
        let database = alpm
            .register_syncdb(repo.name.as_str(), siglevel)
            .with_context(|| format!("Failed to register staged database '{}'", repo.name))?;
        crate::package_managers::alpm_ops::validate_sync_database(&alpm, database)
            .with_context(|| format!("Staged database verification failed for '{}'", repo.name))?;
    }
    Ok(())
}

struct StagedRepository {
    database: PathBuf,
    database_destination: PathBuf,
    signature: PathBuf,
    signature_destination: PathBuf,
}

struct SyncPreparation {
    config: crate::core::pacman_conf::PacmanConfig,
    database_root: PathBuf,
    initial_live_stamps: Vec<LiveFileStamp>,
    staging: tempfile::TempDir,
    staged_database_root: PathBuf,
    staged_sync_dir: PathBuf,
    repos_to_sync: Vec<(String, Vec<String>, PathBuf, alpm::SigLevel)>,
}

fn prepare_sync() -> Result<SyncPreparation> {
    let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to load repository servers from pacman.conf")?;
    let repository_urls = repository_database_urls(&config)?;
    let sync_dir = paths::pacman_sync_dir_result()?;
    let database_root = sync_dir
        .parent()
        .context("Package sync directory has no database root")?
        .to_path_buf();
    std::fs::create_dir_all(&sync_dir)
        .with_context(|| format!("Failed to create {}", sync_dir.display()))?;

    let initial_live_destinations: Vec<PathBuf> = repository_urls
        .iter()
        .flat_map(|(name, _)| {
            [
                sync_dir.join(format!("{name}.db")),
                sync_dir.join(format!("{name}.db.sig")),
            ]
        })
        .collect();
    let initial_live_stamps = observe_live_file_stamps(&initial_live_destinations)?;

    // Download the complete repository set into a same-filesystem staging
    // directory. A failed mirror must not leave a mix of old and new live DBs.
    let staging = tempfile::Builder::new()
        .prefix(".omg-sync-")
        .tempdir_in(&sync_dir)
        .with_context(|| format!("Failed to stage databases in {}", sync_dir.display()))?;
    let staged_database_root = staging.path().join("database-root");
    let staged_sync_dir = staged_database_root.join("sync");
    std::fs::create_dir_all(&staged_sync_dir)
        .context("Failed to create staged pacman sync directory")?;

    // Repository names do not imply a mirror source: an enterprise [core]
    // override must never be replaced with the host's global mirrorlist.
    let require_pgp = crate::core::security::SecurityPolicy::load_current()?.require_pgp;
    let signature_policy = crate::package_managers::alpm_ops::signature_policy(&config)?;
    let repos_to_sync: Vec<(String, Vec<String>, PathBuf, alpm::SigLevel)> = repository_urls
        .into_iter()
        .map(|(name, urls)| {
            let repo = config
                .repos
                .iter()
                .find(|repo| repo.name == name)
                .with_context(|| format!("Missing pacman policy for repository '{name}'"))?;
            let siglevel = effective_database_siglevel(
                signature_policy.default,
                repo.sig_level.as_deref(),
                require_pgp,
            )?;
            let destination = sync_dir.join(format!("{name}.db"));
            Ok((name, urls, destination, siglevel))
        })
        .collect::<Result<_>>()?;

    Ok(SyncPreparation {
        config,
        database_root,
        initial_live_stamps,
        staging,
        staged_database_root,
        staged_sync_dir,
        repos_to_sync,
    })
}

/// Synchronize configured package databases concurrently.
pub async fn sync_databases_parallel() -> Result<()> {
    sync_databases_parallel_with_count().await.map(|_| ())
}

pub(crate) async fn sync_databases_parallel_with_count() -> Result<usize> {
    let SyncPreparation {
        config,
        database_root,
        initial_live_stamps,
        staging,
        staged_database_root,
        staged_sync_dir,
        repos_to_sync,
    } = tokio::task::spawn_blocking(prepare_sync)
        .await
        .context("Database sync preparation task failed")??;

    let client = download_client().clone();
    let repos_count = repos_to_sync.len();
    let mut tasks = tokio::task::JoinSet::new();
    let sync_slots = Arc::new(tokio::sync::Semaphore::new(MAX_PARALLEL_REPO_SYNCS));

    let mut staged_repositories = Vec::with_capacity(repos_count);
    for (name, urls, destination, siglevel) in repos_to_sync {
        let client = client.clone();
        let task = ProgressTask::start(&TaskSpec {
            label: name.clone(),
            kind: TaskKind::Bytes { total: None },
            accent: Accent::Database,
        });
        task.set_message("connecting");
        let staged = staged_sync_dir.join(format!("{name}.db"));
        let staged_signature = staged_sync_dir.join(format!("{name}.db.sig"));
        let signature_destination = signature_path_for(&destination);
        staged_repositories.push(StagedRepository {
            database: staged.clone(),
            database_destination: destination.clone(),
            signature: staged_signature.clone(),
            signature_destination,
        });
        let slots = Arc::clone(&sync_slots);

        tasks.spawn(async move {
            let _permit = slots
                .acquire()
                .await
                .map_err(|error| anyhow::anyhow!("Database sync slot closed: {error}"))?;
            download_db(
                &client,
                urls,
                &staged,
                &staged_signature,
                &destination,
                siglevel,
                &task,
            )
            .await
        });
    }

    let mut errors = Vec::with_capacity(repos_count);
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(e),
            Err(e) => errors.push(anyhow::anyhow!("Task panicked: {e}")),
        }
    }

    crate::cli::modern_ui::clear_live_progress();
    if crate::cli::modern_ui::output_mode() != crate::cli::modern_ui::OutputMode::Quiet {
        println!();
    }

    let staging = if errors.is_empty() {
        let staged_database_root = staged_database_root.clone();
        let verification_config = config.clone();
        let (staging, verification) = tokio::task::spawn_blocking(move || {
            let verification = verify_staged_databases(&staged_database_root, &verification_config);
            (staging, verification)
        })
        .await
        .context("Staged database verification task failed")?;
        if let Err(error) = verification {
            errors.push(error);
        }
        staging
    } else {
        staging
    };

    for error in &errors {
        tracing::error!("Sync error: {error}");
    }
    let failed_downloads = errors.len();
    tokio::task::spawn_blocking(move || {
        let staged_files = staged_repositories
            .into_iter()
            .flat_map(|repo| {
                let signature_present = repo.signature.is_file();
                [
                    StagedFile {
                        staged: repo.database,
                        destination: repo.database_destination,
                        publish: true,
                    },
                    StagedFile {
                        staged: repo.signature,
                        destination: repo.signature_destination,
                        publish: signature_present,
                    },
                ]
            })
            .collect::<Vec<_>>();
        let mut staging = staging;
        let result = commit_staged_files_checked(
            &staged_files,
            failed_downloads,
            &database_root,
            &mut staging,
            Some(&initial_live_stamps),
        );
        crate::package_managers::alpm_direct::clear_alpm_cache();
        result
    })
    .await
    .context("Package database publication task failed")??;
    Ok(repos_count)
}

fn repository_database_urls(
    config: &crate::core::pacman_conf::PacmanConfig,
) -> Result<Vec<(String, Vec<String>)>> {
    anyhow::ensure!(
        !config.repos.is_empty(),
        "pacman configuration contains no repositories"
    );
    let architecture = config.primary_package_architecture()?;
    config
        .repos
        .iter()
        .filter(|repo| {
            repo.usage
                .contains(crate::core::pacman_conf::RepoUsage::SYNC)
        })
        .map(|repo| {
            let servers = config
                .resolve_servers(repo, &architecture)
                .with_context(|| format!("Failed to resolve servers for repo '{}'", repo.name))?;
            anyhow::ensure!(
                !servers.is_empty(),
                "Repository '{}' has no configured servers",
                repo.name
            );
            let urls = servers
                .iter()
                .map(|server| append_url_path(server, &format!("/{}.db", repo.name)))
                .collect();
            Ok((repo.name.clone(), urls))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unchanged_database_keeps_timestamp_but_replacement_changes_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let live = dir.path().join("core.db");
        let staged = dir.path().join("staged.db");
        let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        std::fs::write(&live, b"database")?;
        std::fs::File::open(&live)?.set_modified(modified)?;
        let paths = std::slice::from_ref(&live);
        let before = observe_live_file_stamps(paths)?;
        stage_unchanged_database(&live, &staged, modified).await?;
        assert_eq!(std::fs::read(&staged)?, b"database");
        assert_eq!(std::fs::metadata(&staged)?.modified()?, modified);
        std::fs::rename(staged, &live)?;
        assert_ne!(before, observe_live_file_stamps(paths)?);
        Ok(())
    }

    #[test]
    fn live_stamps_distinguish_absence_from_dangling_links_and_inspection_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let signature = dir.path().join("core.db.sig");
        let paths = std::slice::from_ref(&signature);
        assert_eq!(observe_live_file_stamps(paths)?, [None]);
        std::os::unix::fs::symlink(dir.path().join("missing"), &signature)?;
        assert!(observe_live_file_stamps(paths)?[0].is_some());

        let file = dir.path().join("file");
        std::fs::write(&file, b"data")?;
        let error = observe_live_file_stamps(&[file.join("core.db")]).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotADirectory
        );
        Ok(())
    }

    #[tokio::test]
    async fn unchanged_database_refuses_a_swapped_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let live = dir.path().join("core.db");
        let staged = dir.path().join("staged.db");
        let target = dir.path().join("target");
        std::fs::write(&target, b"unrelated")?;
        let modified = std::fs::metadata(&target)?.modified()?;
        std::os::unix::fs::symlink(target, &live)?;
        let result = stage_unchanged_database(&live, &staged, modified).await;
        assert!(result.is_err());
        assert!(!staged.try_exists()?);
        Ok(())
    }

    #[tokio::test]
    async fn truncated_live_database_cannot_replace_a_staged_download() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let live = dir.path().join("core.db");
        let staged = dir.path().join("staged.db");
        std::fs::write(&live, b"")?;
        std::fs::write(&staged, b"previous")?;
        let modified = std::fs::metadata(&live)?.modified()?;
        let result = stage_unchanged_database(&live, &staged, modified).await;
        assert!(result.is_err());
        assert_eq!(std::fs::read(staged)?, b"previous");
        Ok(())
    }

    #[test]
    fn repository_database_urls_respect_sync_usage() {
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(
            "[options]\nArchitecture = x86_64\n[hidden]\nUsage = Search Install Upgrade\n[visible]\nUsage = Sync\nServer = https://mirror.example/$repo/os/$arch\n"
        ).unwrap();
        let urls = repository_database_urls(&config).unwrap();
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].0, "visible");
        assert_eq!(
            urls[0].1,
            ["https://mirror.example/visible/os/x86_64/visible.db"]
        );
    }

    #[test]
    fn missing_staged_file_releases_publication_lock() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut staging = tempfile::tempdir_in(root.path())?;
        let files = [StagedFile {
            staged: staging.path().join("missing.db"),
            destination: root.path().join("core.db"),
            publish: true,
        }];
        let error = commit_staged_files(&files, 0, root.path(), &mut staging).unwrap_err();
        assert!(error.to_string().contains("Missing staged database"));
        assert!(!root.path().join("db.lck").try_exists()?);
        Ok(())
    }

    #[test]
    fn inspection_failure_releases_publication_lock() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut staging = tempfile::tempdir_in(root.path())?;
        let parent = root.path().join("bad-parent");
        std::fs::write(&parent, b"file")?;
        let staged = staging.path().join("core.db");
        std::fs::write(&staged, b"new")?;
        let files = [StagedFile {
            staged: staged.clone(),
            destination: parent.join("core.db"),
            publish: true,
        }];
        let error =
            commit_staged_files_checked(&files, 0, root.path(), &mut staging, Some(&[None]))
                .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotADirectory
        );
        assert!(!root.path().join("db.lck").try_exists()?);
        assert_eq!(std::fs::read(staged)?, b"new");
        Ok(())
    }

    #[test]
    fn database_publication_preserves_unexpected_directories() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = tempfile::tempdir_in(root.path()).unwrap();
        let destination = root.path().join("core.db");
        let staged = staging.path().join("core.staged");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("keep"), b"existing contents").unwrap();
        std::fs::write(&staged, b"new database").unwrap();

        let result = commit_staged_databases(&[(staged, destination.clone())], 0, &mut staging);
        drop(staging);
        assert!(
            destination.is_dir(),
            "publication must not replace a directory"
        );
        let error = result.expect_err("unexpected destination kind must be refused");
        assert!(error.to_string().contains("not a file or symlink"));
        assert_eq!(
            std::fs::read(destination.join("keep")).unwrap(),
            b"existing contents"
        );
    }

    #[test]
    fn database_publication_replaces_symlinks_without_changing_their_targets() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = tempfile::tempdir_in(root.path()).unwrap();
        let destination = root.path().join("core.db");
        let target = root.path().join("shared.db");
        let staged = staging.path().join("core.staged");
        std::fs::write(&target, b"shared database").unwrap();
        std::os::unix::fs::symlink(&target, &destination).unwrap();
        std::fs::write(&staged, b"new database").unwrap();

        commit_staged_databases(&[(staged, destination.clone())], 0, &mut staging).unwrap();
        drop(staging);
        assert!(std::fs::symlink_metadata(&destination).unwrap().is_file());
        assert_eq!(std::fs::read(destination).unwrap(), b"new database");
        assert_eq!(std::fs::read(target).unwrap(), b"shared database");
    }

    #[test]
    fn rollback_removes_new_database_without_a_predecessor() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = tempfile::tempdir_in(root.path()).unwrap();
        let destination = root.path().join("core.db");
        let staged = staging.path().join("core.staged");
        let extra = staging.path().join("extra.staged");
        std::fs::write(&staged, b"new database").unwrap();
        std::fs::write(&extra, b"new extra database").unwrap();

        commit_staged_databases(
            &[
                (staged.clone(), destination.clone()),
                (extra, root.path().join("missing/extra.db")),
            ],
            0,
            &mut staging,
        )
        .expect_err("publication to a missing parent must fail");
        assert!(
            !destination.exists(),
            "rollback must restore the original absence"
        );
        assert_eq!(std::fs::read(staged).unwrap(), b"new database");
        drop(staging);
        assert!(!destination.exists());
    }

    #[test]
    fn failed_publication_restores_symlink_identity() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = tempfile::tempdir_in(root.path()).unwrap();
        let destination = root.path().join("core.db");
        let target = root.path().join("shared.db");
        let staged = staging.path().join("core.staged");
        let extra = staging.path().join("extra.staged");
        std::fs::write(&target, b"shared database").unwrap();
        std::os::unix::fs::symlink(&target, &destination).unwrap();
        std::fs::write(&staged, b"new database").unwrap();
        std::fs::write(&extra, b"new extra database").unwrap();

        commit_staged_databases(
            &[
                (staged, destination.clone()),
                (extra, root.path().join("missing/extra.db")),
            ],
            0,
            &mut staging,
        )
        .expect_err("publication to a missing parent must fail");
        drop(staging);
        assert_eq!(std::fs::read_link(destination).unwrap(), target);
        assert_eq!(std::fs::read(target).unwrap(), b"shared database");
    }

    #[test]
    fn failed_database_rollback_retains_its_recovery_files() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = tempfile::tempdir_in(root.path()).unwrap();
        let backup = staging.path().join("core.backup");
        let destination = root.path().join("core.db");
        std::fs::write(&backup, b"old database").unwrap();
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("peer-file"), b"peer").unwrap();
        let mut publications = [DatabasePublication {
            staged: staging.path().join("core.staged"),
            destination: destination.clone(),
            publish: true,
            backup: Some(backup.clone()),
            published: false,
        }];

        let errors = rollback_database_publication(&mut publications, &mut staging);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("failed to restore"))
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains(staging.path().to_str().unwrap()))
        );
        drop(staging);
        assert_eq!(
            std::fs::read(backup).expect("recovery backup must survive failed rollback"),
            b"old database"
        );
        assert_eq!(
            std::fs::read(destination.join("peer-file")).unwrap(),
            b"peer"
        );
    }

    #[test]
    fn database_publication_respects_an_existing_alpm_lease() {
        let mut directory = tempfile::tempdir().expect("database root");
        let live = directory.path().join("core.db");
        let staged = directory.path().join("core.staged");
        std::fs::write(&live, b"old").unwrap();
        std::fs::write(&staged, b"new").unwrap();
        let lease = alpm::Alpm::new("/", directory.path().to_str().unwrap()).unwrap();
        lease.trans_init(alpm::TransFlag::empty()).unwrap();

        let error = commit_staged_databases(&[(staged.clone(), live.clone())], 0, &mut directory)
            .expect_err("a leased database must refuse publication");
        assert_eq!(
            error.downcast_ref::<alpm::Error>(),
            Some(&alpm::Error::HandleLock)
        );
        assert_eq!(std::fs::read(&live).unwrap(), b"old");
        assert_eq!(std::fs::read(&staged).unwrap(), b"new");
        assert!(directory.path().join("db.lck").exists());

        drop(lease);
        commit_staged_databases(&[(staged, live.clone())], 0, &mut directory).unwrap();
        assert_eq!(std::fs::read(live).unwrap(), b"new");
        assert!(!directory.path().join("db.lck").exists());
    }

    #[test]
    fn database_publication_preserves_unheld_database_lock() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let mut directory = tempfile::tempdir()?;
        let live = directory.path().join("core.db");
        let staged = directory.path().join("core.staged");
        let lock = directory.path().join("db.lck");
        std::fs::write(&live, b"old")?;
        std::fs::write(&staged, b"new")?;
        std::fs::write(&lock, b"unheld-lock-evidence")?;
        let inode = std::fs::metadata(&lock)?.ino();

        let error = commit_staged_databases(&[(staged.clone(), live.clone())], 0, &mut directory)
            .expect_err("publication must refuse an existing unheld database lock");
        assert!(error.to_string().contains("lock"));
        assert_eq!(
            error.downcast_ref::<alpm::Error>(),
            Some(&alpm::Error::HandleLock)
        );
        assert_eq!(
            error.to_string(),
            format!(
                "Package database lock {} exists without an observed open holder; refusing automatic removal. Stop all package managers and verify their transactions have ended before explicitly recovering the lock. Run `omg doctor` for lock diagnostics.",
                lock.display()
            )
        );
        assert_eq!(std::fs::read(&live)?, b"old");
        assert_eq!(std::fs::read(&staged)?, b"new");
        assert_eq!(std::fs::read(&lock)?, b"unheld-lock-evidence");
        assert_eq!(std::fs::metadata(&lock)?.ino(), inode);
        Ok(())
    }

    #[test]
    fn database_publication_refuses_a_stale_lock_file() {
        let mut directory = tempfile::tempdir().expect("database root");
        let live = directory.path().join("core.db");
        let staged = directory.path().join("core.staged");
        let lock = directory.path().join("db.lck");
        std::fs::write(&live, b"old").unwrap();
        std::fs::write(&staged, b"new").unwrap();
        std::fs::write(&lock, b"").unwrap();

        let error = commit_staged_databases(&[(staged.clone(), live.clone())], 0, &mut directory)
            .expect_err("an unheld lock must require deliberate recovery");
        assert_eq!(
            error.downcast_ref::<alpm::Error>(),
            Some(&alpm::Error::HandleLock)
        );
        assert_eq!(std::fs::read(live).unwrap(), b"old");
        assert_eq!(std::fs::read(staged).unwrap(), b"new");
        assert_eq!(std::fs::read(lock).unwrap(), b"");
    }

    #[test]
    fn failed_staged_set_does_not_replace_live_databases() {
        let mut directory = tempfile::tempdir().expect("database directory");
        let live = directory.path().join("core.db");
        let staged = directory.path().join("core.db.staged");
        std::fs::write(&live, b"old").expect("seed live database");
        std::fs::write(&staged, b"new").expect("seed staged database");

        let error = commit_staged_databases(&[(staged, live.clone())], 1, &mut directory)
            .expect_err("failed download set must not publish");

        assert!(error.to_string().contains("1 database"));
        assert_eq!(std::fs::read(live).expect("live database"), b"old");
    }

    #[test]
    fn missing_optional_signature_preserves_live_signature() {
        let mut directory = tempfile::tempdir().expect("database directory");
        let database_root = directory.path().to_path_buf();
        let live_database = directory.path().join("core.db");
        let live_signature = directory.path().join("core.db.sig");
        let staged_database = directory.path().join("core.staged");
        let absent_signature = directory.path().join("core.sig.absent");
        std::fs::write(&live_database, b"old").expect("seed live database");
        std::fs::write(&live_signature, b"old-signature").expect("seed live signature");
        std::fs::write(&staged_database, b"new").expect("stage database");

        commit_staged_files(
            &[
                StagedFile {
                    staged: staged_database,
                    destination: live_database.clone(),
                    publish: true,
                },
                StagedFile {
                    staged: absent_signature,
                    destination: live_signature.clone(),
                    publish: false,
                },
            ],
            0,
            &database_root,
            &mut directory,
        )
        .expect("publish unsigned optional database");

        assert_eq!(std::fs::read(live_database).unwrap(), b"new");
        // Publication must never delete a signature that was not replaced.
        // The download path already refuses to downgrade a signed repository
        // to unsigned, so this only guards the deletion itself.
        assert_eq!(
            std::fs::read(&live_signature).unwrap(),
            b"old-signature",
            "a signature the mirror did not replace must be left in place"
        );
    }

    #[test]
    fn publication_failure_restores_every_live_database() {
        let mut directory = tempfile::tempdir().expect("database directory");
        let directory_path = directory.path().to_path_buf();
        let core_live = directory.path().join("core.db");
        let core_staged = directory.path().join("core.staged");
        let extra_staged = directory.path().join("extra.staged");
        let extra_live = directory.path().join("missing-parent/extra.db");
        std::fs::write(&core_live, b"old-core").expect("seed live core");
        std::fs::write(&core_staged, b"new-core").expect("stage core");
        std::fs::write(&extra_staged, b"new-extra").expect("stage extra");

        let error = commit_staged_databases(
            &[
                (core_staged.clone(), core_live.clone()),
                (extra_staged.clone(), extra_live),
            ],
            0,
            &mut directory,
        )
        .expect_err("a mid-publication failure must roll back earlier databases");

        assert!(error.to_string().contains("Failed to publish"), "{error}");
        assert_eq!(std::fs::read(core_live).unwrap(), b"old-core");
        assert_eq!(std::fs::read(core_staged).unwrap(), b"new-core");
        assert_eq!(std::fs::read(extra_staged).unwrap(), b"new-extra");
        assert!(!directory.path().join("db.lck").exists());
        drop(directory);
        assert!(
            !directory_path.exists(),
            "successful rollback must permit cleanup"
        );
    }

    #[test]
    fn published_database_is_world_readable_like_pacman() {
        let mut directory = tempfile::tempdir().expect("database directory");
        let live = directory.path().join("core.db");
        let staged = directory.path().join("core.db.staged");
        std::fs::write(&staged, b"new").expect("seed staged database");
        // tempfile staging creates 0600; the published database must not
        // inherit it or unprivileged readers are locked out.
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
            .expect("seed staged mode");

        commit_staged_databases(&[(staged, live.clone())], 0, &mut directory)
            .expect("publish staged database");

        assert_eq!(std::fs::read(&live).unwrap(), b"new");
        let mode = std::fs::metadata(&live)
            .expect("live database")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o644,
            "sync databases must be 0644 like pacman"
        );
    }

    fn write_empty_catalog(database: &Path) {
        let file = std::fs::File::create(database).expect("create valid empty catalog");
        let gzip = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        tar::Builder::new(gzip)
            .into_inner()
            .unwrap()
            .finish()
            .unwrap();
    }

    #[test]
    fn staged_database_verification_accepts_missing_optional_signature() {
        let directory = tempfile::tempdir().expect("staging root");
        let database_root = directory.path().join("database-root");
        let sync_dir = database_root.join("sync");
        let keyring = directory.path().join("gnupg");
        std::fs::create_dir_all(&sync_dir).expect("staged sync directory");
        std::fs::create_dir_all(&keyring).expect("test keyring directory");
        let database = sync_dir.join("core.db");
        std::fs::write(&database, b"database").expect("malformed staged database");
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(&format!(
            "[options]\nGPGDir = {}\nSigLevel = Required DatabaseOptional\n\n[core]\nServer = https://mirror.example/$repo/$arch\n",
            keyring.display()
        ))
        .expect("pacman config");

        assert!(verify_staged_databases(&database_root, &config).is_err());
        write_empty_catalog(&database);
        verify_staged_databases(&database_root, &config)
            .expect("DatabaseOptional must permit an absent detached signature");
        let enforced = verify_staged_databases_with_policy(&database_root, &config, true)
            .expect_err("require_pgp must reject an unsigned DatabaseOptional repository");
        assert!(
            enforced
                .to_string()
                .contains("Staged database verification failed")
        );
    }

    #[test]
    fn require_pgp_enforces_trusted_database_signatures() {
        let permissive = alpm::SigLevel::DATABASE_OPTIONAL
            | alpm::SigLevel::DATABASE_MARGINAL_OK
            | alpm::SigLevel::DATABASE_UNKNOWN_OK
            | alpm::SigLevel::USE_DEFAULT;
        assert_eq!(
            enforce_required_database_signature(permissive, false),
            permissive
        );
        let enforced = enforce_required_database_signature(permissive, true);
        assert!(enforced.contains(alpm::SigLevel::DATABASE));
        assert!(!enforced.contains(alpm::SigLevel::DATABASE_OPTIONAL));
        assert!(!enforced.contains(alpm::SigLevel::DATABASE_MARGINAL_OK));
        assert!(!enforced.contains(alpm::SigLevel::DATABASE_UNKNOWN_OK));
        assert!(!enforced.contains(alpm::SigLevel::USE_DEFAULT));
    }

    #[test]
    fn staged_database_verification_rejects_invalid_signature() {
        let directory = tempfile::tempdir().expect("staging root");
        let database_root = directory.path().join("database-root");
        let sync_dir = database_root.join("sync");
        let keyring = directory.path().join("gnupg");
        std::fs::create_dir_all(&sync_dir).expect("staged sync directory");
        std::fs::create_dir_all(&keyring).expect("test keyring directory");
        write_empty_catalog(&sync_dir.join("core.db"));
        std::fs::write(sync_dir.join("core.db.sig"), b"not-an-openpgp-signature")
            .expect("invalid detached signature");
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(&format!(
            "[options]\nGPGDir = {}\nSigLevel = Required DatabaseRequired\n\n[core]\nServer = https://mirror.example/$repo/$arch\n",
            keyring.display()
        ))
        .expect("pacman config");

        let error = verify_staged_databases(&database_root, &config)
            .expect_err("an invalid detached database signature must fail closed");
        assert!(
            error
                .to_string()
                .contains("Staged database verification failed")
        );
    }

    #[test]
    fn database_signature_url_tracks_database_url() {
        assert_eq!(
            append_url_path("https://mirror.example/core/os/x86_64/core.db", ".sig"),
            "https://mirror.example/core/os/x86_64/core.db.sig"
        );
        let db = append_url_path("https://backup.example/extra/?id=1", "/extra.db");
        assert_eq!(db, "https://backup.example/extra/extra.db?id=1");
        assert_eq!(
            append_url_path(&db, ".sig"),
            "https://backup.example/extra/extra.db.sig?id=1"
        );
    }

    #[test]
    fn db_urls_substitute_repo_and_running_kernel_machine() {
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(
            "[options]\nArchitecture = auto explicit-machine\n\n\
             [core]\nServer = https://mirror.example.com/$repo/os/$arch\n\n\
             [extra]\nServer = https://mirror.example.com/$repo/os/$arch\n",
        )
        .expect("valid repository fixtures");
        let kernel = nix::sys::utsname::uname().expect("running kernel identity");
        let machine = kernel.machine().to_str().expect("UTF-8 kernel machine");
        let urls = repository_database_urls(&config).expect("resolved repository URLs");
        assert_eq!(urls.len(), 2);
        for ((name, servers), repo) in urls.into_iter().zip(["core", "extra"]) {
            assert_eq!(name, repo);
            assert_eq!(
                servers,
                [format!(
                    "https://mirror.example.com/{repo}/os/{machine}/{repo}.db"
                )]
            );
        }
    }

    #[test]
    fn every_repository_uses_its_own_configured_servers() {
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(
            "[options]\nArchitecture = test-arch auto\n\n[core]\nServer = https://internal.example/$repo/os/$arch\n\
             Server = https://backup.example/$repo/$arch\n\n\
             [chaotic-aur]\nServer = https://community.example/$repo/$arch\n",
        )
        .expect("pacman config");

        let repos = repository_database_urls(&config).expect("repository URLs should resolve");
        assert_eq!(
            repos,
            [
                (
                    "core".to_string(),
                    vec![
                        "https://internal.example/core/os/test-arch/core.db".to_string(),
                        "https://backup.example/core/test-arch/core.db".to_string(),
                    ]
                ),
                (
                    "chaotic-aur".to_string(),
                    vec![
                        "https://community.example/chaotic-aur/test-arch/chaotic-aur.db"
                            .to_string()
                    ]
                )
            ]
        );
    }

    #[test]
    fn repositories_without_servers_fail_the_complete_sync_set() {
        let config = crate::core::pacman_conf::PacmanConfig::parse_str(
            "[options]\n\n[core]\nServer = https://mirror.example/$repo/$arch\n\n[extra]\n",
        )
        .expect("pacman config");

        let error =
            repository_database_urls(&config).expect_err("missing repo policy must fail closed");
        assert!(error.to_string().contains("extra"), "{error:#}");
    }

    async fn spawn_http_script(responses: Vec<&'static str>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback test listener");
        let addr = listener.local_addr().expect("listener addr");
        tokio::spawn(async move {
            for response in responses {
                let (mut stream, _) = listener.accept().await.expect("accept test connection");
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write test response");
            }
        });
        format!("http://{addr}/core.db")
    }

    #[tokio::test]
    async fn staging_and_live_metadata_error_paths_are_covered() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"file")?;

        let mkdir_err = begin_same_dir_temp(&blocker.join("nested/core.db"))
            .await
            .expect_err("cannot create directory beneath regular file");
        assert!(
            mkdir_err
                .to_string()
                .contains("Failed to create download directory")
        );

        let temp_err = begin_same_dir_temp(Path::new("/proc/core.db"))
            .await
            .expect_err("cannot create temp file in procfs root");
        assert!(
            temp_err
                .to_string()
                .contains("Failed to create temporary download")
        );

        let live = dir.path().join("core.db");
        std::fs::write(&live, b"db")?;
        let wrong_mtime = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let stale_err = stage_unchanged_database(&live, &dir.path().join("staged.db"), wrong_mtime)
            .await
            .expect_err("mtime mismatch must fail");
        assert!(
            stale_err
                .to_string()
                .contains("Live database changed before staging")
        );

        assert!(
            live_entry_metadata_async(&dir.path().join("missing"))
                .await?
                .is_none()
        );
        assert!(live_entry_metadata_async(&live).await?.is_some());
        let meta_err = live_entry_metadata_async(&blocker.join("child"))
            .await
            .expect_err("non-directory parent must fail");
        assert!(meta_err.to_string().contains("Failed to inspect"));

        let mut staging = tempfile::tempdir_in(dir.path())?;
        let staged = staging.path().join("core.staged");
        std::fs::write(&staged, b"new")?;
        let files = [StagedFile {
            staged,
            destination: live,
            publish: true,
        }];
        let concurrent_err =
            commit_staged_files_checked(&files, 0, dir.path(), &mut staging, Some(&[None]))
                .expect_err("changed live stamp must abort publication");
        assert!(concurrent_err.to_string().contains("changed concurrently"));
        Ok(())
    }

    #[tokio::test]
    async fn signature_download_outcomes_and_retries_are_covered() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let client = Client::new();
        let live_sig = dir.path().join("core.db.sig");
        let staged_dir_sig = dir.path().join("staged-dir.sig");
        std::fs::create_dir(&staged_dir_sig)?;

        let clear_err = download_database_signature(
            &client,
            "http://127.0.0.1:1/core.db",
            &staged_dir_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("directory at staged signature cannot be cleared");
        assert!(
            clear_err
                .to_string()
                .contains("Failed to clear a staged database signature")
        );

        let staged_sig = dir.path().join("core.db.sig.staged");
        let invalid_url_err = download_database_signature(
            &client,
            "not-a-url",
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("invalid URL fails immediately without retrying");
        assert!(
            invalid_url_err
                .to_string()
                .contains("Failed to download database signature")
        );

        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let closed_addr = closed.local_addr()?;
        drop(closed);
        let closed_err = download_database_signature(
            &client,
            &format!("http://{closed_addr}/core.db"),
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("refused connection exhausts retries");
        assert!(
            closed_err
                .to_string()
                .contains("Failed to download database signature")
        );

        let r404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let r503 =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let r403 = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let r200_empty = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let optional = alpm::SigLevel::DATABASE | alpm::SigLevel::DATABASE_OPTIONAL;

        let url_opt_ok = spawn_http_script(vec![r404]).await;
        download_database_signature(&client, &url_opt_ok, &staged_sig, &live_sig, optional).await?;

        std::fs::write(&live_sig, b"existing-sig")?;
        let url_downgrade = spawn_http_script(vec![r404]).await;
        let downgrade_err =
            download_database_signature(&client, &url_downgrade, &staged_sig, &live_sig, optional)
                .await
                .expect_err("existing live signature blocks unsigned downgrade");
        assert!(downgrade_err.to_string().contains("refusing to downgrade"));

        let blocker = dir.path().join("blocker-sig");
        std::fs::write(&blocker, b"file")?;
        let url_bad_meta = spawn_http_script(vec![r404]).await;
        let meta_err = download_database_signature(
            &client,
            &url_bad_meta,
            &staged_sig,
            &blocker.join("core.db.sig"),
            optional,
        )
        .await
        .expect_err("invalid live signature parent fails");
        assert!(meta_err.to_string().contains("Failed to inspect"));

        let url_503 = spawn_http_script(vec![r503, r503, r503]).await;
        let retry_status_err = download_database_signature(
            &client,
            &url_503,
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("503 exhausts retries");
        assert!(retry_status_err.to_string().contains("503"));

        let url_403 = spawn_http_script(vec![r403]).await;
        let forbidden_err = download_database_signature(
            &client,
            &url_403,
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("403 advances to next mirror");
        assert!(forbidden_err.to_string().contains("403"));

        let url_empty = spawn_http_script(vec![r200_empty]).await;
        let empty_err = download_database_signature(
            &client,
            &url_empty,
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await
        .expect_err("empty signature body fails immediately without retrying");
        assert!(empty_err.to_string().contains("was empty"));

        let r200_truncated =
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc";
        let r200_sig_ok = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nsig";
        let url_truncated_then_ok = spawn_http_script(vec![r200_truncated, r200_sig_ok]).await;
        download_database_signature(
            &client,
            &url_truncated_then_ok,
            &staged_sig,
            &live_sig,
            alpm::SigLevel::DATABASE,
        )
        .await?;
        assert_eq!(std::fs::read(&staged_sig)?, b"sig");
        Ok(())
    }

    #[tokio::test]
    async fn download_db_covers_mirror_race_connect_err_304_and_sig_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let client = Client::new();
        let staged = dir.path().join("staged.db");
        let staged_sig = dir.path().join("staged.db.sig");
        let live = dir.path().join("live.db");
        let task = ProgressTask::start(&TaskSpec {
            label: "core".to_string(),
            kind: TaskKind::Bytes { total: None },
            accent: Accent::Database,
        });

        let r200_head = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let r200_db = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\ndb";
        let r304 = "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n";
        let r403 = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

        let mirror_a = spawn_http_script(vec![r200_head, r200_db, r403]).await;
        let mirror_b = spawn_http_script(vec![r403, r403]).await;
        let race_err = download_db(
            &client,
            vec![mirror_a, mirror_b],
            &staged,
            &staged_sig,
            &live,
            alpm::SigLevel::DATABASE,
            &task,
        )
        .await
        .expect_err("mirror A sig failure and mirror B 403 both fail");
        assert!(race_err.to_string().contains("403"));

        let url_unexpected_304 = spawn_http_script(vec![r304]).await;
        let unexpected_304_err = download_db(
            &client,
            vec![url_unexpected_304],
            &staged,
            &staged_sig,
            &live,
            alpm::SigLevel::DATABASE,
            &task,
        )
        .await
        .expect_err("304 without existing live database must fail");
        assert!(
            unexpected_304_err
                .to_string()
                .contains("Unexpected HTTP 304")
        );

        let connect_err = download_db(
            &client,
            vec!["not-a-url".to_string()],
            &staged,
            &staged_sig,
            &live,
            alpm::SigLevel::NONE,
            &task,
        )
        .await
        .expect_err("invalid URL fails to connect");
        assert!(connect_err.to_string().contains("Failed to connect"));

        std::fs::write(&live, b"db")?;
        let url_304_sig_fail = spawn_http_script(vec![r304, r403]).await;
        let sig_304_err = download_db(
            &client,
            vec![url_304_sig_fail],
            &staged,
            &staged_sig,
            &live,
            alpm::SigLevel::DATABASE,
            &task,
        )
        .await
        .expect_err("304 with failing signature fails");
        assert!(sig_304_err.to_string().contains("403"));

        let r200_empty = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let url_empty_db = spawn_http_script(vec![r200_empty]).await;
        let empty_db_err = download_db(
            &client,
            vec![url_empty_db],
            &staged,
            &staged_sig,
            &dir.path().join("missing-live.db"),
            alpm::SigLevel::NONE,
            &task,
        )
        .await
        .expect_err("empty database body fails without retrying the same mirror");
        assert!(empty_db_err.to_string().contains("was empty"));

        let r200_truncated =
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc";
        let url_truncated_then_ok = spawn_http_script(vec![r200_truncated, r200_db]).await;
        download_db(
            &client,
            vec![url_truncated_then_ok],
            &staged,
            &staged_sig,
            &dir.path().join("missing-live.db"),
            alpm::SigLevel::NONE,
            &task,
        )
        .await?;
        assert_eq!(std::fs::read(&staged)?, b"db");

        let blocker = dir.path().join("stage-blocker");
        std::fs::write(&blocker, b"file")?;
        let url_304_stage_fail = spawn_http_script(vec![r304]).await;
        let stage_304_err = download_db(
            &client,
            vec![url_304_stage_fail],
            &blocker.join("nested/staged.db"),
            &staged_sig,
            &live,
            alpm::SigLevel::NONE,
            &task,
        )
        .await
        .expect_err("304 staging error must propagate after finishing progress task");
        assert!(
            stage_304_err
                .to_string()
                .contains("Failed to stage unchanged database")
        );
        Ok(())
    }
}
