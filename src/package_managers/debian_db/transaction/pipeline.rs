//! Concurrent downloads and the blocking unpack worker.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use futures::stream::{self, StreamExt};
use tokio::sync::mpsc;

use super::super::validation::require_verified_deb;
use super::install::MAX_QUEUED_PACKAGES;
use super::{Transaction, TransactionGuards};
use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};

/// Maximum concurrent package downloads (pipelined architecture)
const MAX_CONCURRENT_PACKAGE_DOWNLOADS: usize = 48;

/// Maximum retries per download
const MAX_DOWNLOAD_RETRIES: u32 = 3;

/// Initial backoff for retries (doubles each retry)
const INITIAL_BACKOFF_MS: u64 = 200;

impl Transaction {
    /// Unpack each package as it arrives while the remaining downloads continue.
    pub(super) async fn download_and_unpack_pipelined(
        &mut self,
        guards: TransactionGuards,
    ) -> Result<()> {
        // Reuse the canonical large-download client so timeout, TLS, pooling,
        // and User-Agent policy cannot drift between package backends.
        let client = crate::core::http::download_client().clone();

        let temp_dir = self.transaction_temp_dir()?;

        // Collect all packages that need downloading
        let packages_to_download: Vec<(usize, String, String, String, Option<String>, u64)> = self
            .to_install
            .iter()
            .chain(self.to_upgrade.iter())
            .enumerate()
            .filter_map(|(idx, action)| {
                action.url.as_ref().map(|url| {
                    (
                        idx,
                        action.name.clone(),
                        action.version.clone(),
                        url.clone(),
                        action.sha256.clone(),
                        action.size,
                    )
                })
            })
            .collect();

        if packages_to_download.is_empty() {
            return self
                .install_on_worker(guards, PathBuf::from("/"), |_| async { Vec::new() })
                .await;
        }

        // OPTIMIZATION: Pre-warm connections to the mirror (fire and forget)
        // Extract unique hosts and make HEAD requests to establish connections
        if let Some((_, _, _, first_url, _, _)) = packages_to_download.first()
            && let Ok(url) = reqwest::Url::parse(first_url)
        {
            let warm_url = format!("{}://{}/", url.scheme(), url.host_str().unwrap_or(""));
            // Fire off HEAD requests to warm up connection pool (no waiting)
            for _ in 0..2 {
                let client = client.clone();
                let warm_url = warm_url.clone();
                tokio::spawn(async move {
                    let _ = client.head(&warm_url).send().await;
                });
            }
        }

        let total_packages = packages_to_download.len();
        tracing::info!(
            "Pipelined processing {} packages (download: {}, unpack queue: {})",
            total_packages,
            MAX_CONCURRENT_PACKAGE_DOWNLOADS,
            MAX_QUEUED_PACKAGES
        );

        // Setup progress lanes
        let overall = ProgressTask::start(&TaskSpec {
            label: "Processing".to_string(),
            kind: TaskKind::Items {
                total: total_packages as u64,
            },
            accent: Accent::System,
        });

        let download = move |tx: mpsc::Sender<(PathBuf, String)>| async move {
            // Pre-create the download task futures with their own sender clones
            let download_futures: Vec<_> = packages_to_download
                .into_iter()
                .map(|(idx, name, version, url, sha256, expected_size)| {
                    let client = client.clone();
                    let temp_dir = temp_dir.clone();
                    let tx = tx.clone();
                    let task = ProgressTask::start(&TaskSpec {
                        label: name.clone(),
                        kind: TaskKind::Bytes { total: None },
                        accent: Accent::Network,
                    });

                    async move {
                        let result = download_package_streaming(
                            &client,
                            &name,
                            &version,
                            &url,
                            &temp_dir,
                            &task,
                            sha256.as_deref(),
                            expected_size,
                        )
                        .await;

                        match result {
                            Ok(path) => {
                                task.finish(Outcome::Done);

                                // Fail loudly if the unpack worker is gone; a silent
                                // send failure would count the package as downloaded
                                // while it is never unpacked or configured.
                                tx.send((path.clone(), name.clone()))
                                    .await
                                    .map_err(|_| {
                                        anyhow::anyhow!(
                                            "unpack worker exited before receiving '{name}'; transaction aborted"
                                        )
                                    })?;
                                Ok((idx, path))
                            }
                            Err(e) => {
                                task.set_message(&format!("{e}"));
                                task.finish(Outcome::Failed);
                                Err(e)
                            }
                        }
                    }
                })
                .collect();

            drop(tx);

            // Run downloads concurrently
            let results: Vec<_> = stream::iter(download_futures)
                .buffer_unordered(MAX_CONCURRENT_PACKAGE_DOWNLOADS)
                .inspect(|_| overall.inc(1))
                .collect()
                .await;

            // The lane reports through the unpack summary below, so clear it
            // without printing a durable line (there is no `finish_and_clear`
            // on the lane handle by design).
            overall.clear();

            results
        };
        self.install_on_worker(guards, PathBuf::from("/"), download)
            .await
    }
}

/// Download a package with streaming to disk (lower memory usage)
///
/// OPTIMIZATION: Streams response directly to disk instead of buffering in memory.
/// This reduces memory pressure and allows the OS to optimize disk writes.
async fn download_package_streaming(
    client: &reqwest::Client,
    name: &str,
    version: &str,
    url: &str,
    temp_dir: &Path,
    progress: &ProgressTask,
    sha256: Option<&str>,
    expected_size: u64,
) -> Result<PathBuf> {
    // A compromised mirror must not be able to fill the disk: abort once the
    // response doubles the metadata-declared size plus a 1 MiB slack.
    let max_bytes = if expected_size > 0 {
        Some(expected_size.saturating_mul(2).saturating_add(1024 * 1024))
    } else {
        None
    };

    let filename = format!("{name}_{version}.deb");
    let dest = temp_dir.join(&filename);

    // OPTIMIZATION: Fast path - download without retry overhead.
    match download_streaming_once(client, url, &dest, progress, max_bytes).await {
        Ok(()) => {
            tracing::debug!("Successfully downloaded {} to {}", name, dest.display());
            require_verified_deb(&dest, name, sha256)?;
            return Ok(dest);
        }
        Err(e) => {
            tracing::debug!("First download attempt failed for {}: {}", name, e);
        }
    }

    // Retry path (only if first attempt failed)
    let mut last_error = None;
    for attempt in 1..MAX_DOWNLOAD_RETRIES {
        let backoff =
            crate::core::http::retry_backoff(Duration::from_millis(INITIAL_BACKOFF_MS), attempt);
        progress.set_message(&format!("retry {}/{}", attempt + 1, MAX_DOWNLOAD_RETRIES));
        tokio::time::sleep(backoff).await;

        match download_streaming_once(client, url, &dest, progress, max_bytes).await {
            Ok(()) => {
                tracing::debug!("Retry succeeded for {}", name);
                require_verified_deb(&dest, name, sha256)?;
                return Ok(dest);
            }
            Err(e) => {
                tracing::warn!(
                    "Download attempt {} failed for {}: {}",
                    attempt + 1,
                    name,
                    e
                );
                last_error = Some(e);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        anyhow::anyhow!("Failed to download {name} after {MAX_DOWNLOAD_RETRIES} retries")
    }))
}

/// Abort a download once it grows past the metadata-derived ceiling.
fn enforce_download_cap(downloaded: u64, max_bytes: Option<u64>, url: &str) -> Result<()> {
    if let Some(max) = max_bytes
        && downloaded > max
    {
        anyhow::bail!(
            "Download from {} reached {downloaded} bytes, exceeding the \
             expected maximum of {max} bytes; refusing to fill the disk",
            crate::core::http::redact_url(url)
        );
    }
    Ok(())
}

/// Stream download directly to disk
async fn download_streaming_once(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    progress: &ProgressTask,
    max_bytes: Option<u64>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let safe_url = crate::core::http::redact_url(url);
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to request {safe_url}"))?;

    if !response.status().is_success() {
        anyhow::bail!("HTTP {} for {safe_url}", response.status());
    }

    // Set total size for progress bar
    let total_size = response.content_length().unwrap_or(0);
    if total_size > 0 {
        progress.set_total(Some(total_size));
    }

    // OPTIMIZATION: Stream to file with larger buffer (64KB) to reduce syscalls
    let mut file = tokio::fs::File::create(dest)
        .await
        .with_context(|| format!("Failed to create file: {}", dest.display()))?;

    let mut stream = response.bytes_stream();
    let mut downloaded: u64 = 0;

    // OPTIMIZATION: Smaller write buffer (8KB) to reduce memory pressure
    // Modern filesystems handle small writes efficiently
    let mut write_buffer = Vec::with_capacity(8192); // 8KB buffer

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("Failed to read chunk from {safe_url}"))?;

        // OPTIMIZATION: Batch small chunks into 8KB writes
        write_buffer.extend_from_slice(&chunk);

        // Flush buffer when it reaches 8KB (good balance of memory and syscall efficiency)
        if write_buffer.len() >= 8192 {
            file.write_all(&write_buffer)
                .await
                .with_context(|| format!("Failed to write to {}", dest.display()))?;
            downloaded += write_buffer.len() as u64;
            enforce_download_cap(downloaded, max_bytes, url)?;
            progress.set_position(downloaded);
            write_buffer.clear();
        }
    }

    // Write remaining buffered data
    if !write_buffer.is_empty() {
        file.write_all(&write_buffer)
            .await
            .with_context(|| format!("Failed to write final chunk to {}", dest.display()))?;
        downloaded += write_buffer.len() as u64;
        enforce_download_cap(downloaded, max_bytes, url)?;
        progress.set_position(downloaded);
    }

    // Clear buffer explicitly to release memory immediately
    drop(write_buffer);

    // Flush but don't fsync (unsafe-io optimization - OS handles durability)
    file.flush().await?;

    Ok(())
}
