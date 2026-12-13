//! Bounded, resumable runtime transfers. The returned temporary file stays
//! private until its caller verifies the digest or detached signature.

use std::io::SeekFrom;
use std::path::Path;

use anyhow::{Context, Result};
use sha2::Digest;

use super::{GITHUB_USER_AGENT, MAX_RUNTIME_DOWNLOAD_BYTES};
use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};

#[derive(Clone)]
pub(super) struct ResumeRequest {
    pub(super) offset: u64,
    pub(super) total: u64,
    pub(super) validator: reqwest::header::HeaderValue,
}

impl ResumeRequest {
    fn from_prefix(
        representation: Option<&(u64, reqwest::header::HeaderValue)>,
        offset: u64,
    ) -> Option<Self> {
        let (total, validator) = representation?;
        (offset > 0 && offset < *total).then(|| Self {
            offset,
            total: *total,
            validator: validator.clone(),
        })
    }

    fn validate_response(&self, response: &reqwest::Response) -> Result<u64> {
        let actual_validator = response.headers().get(reqwest::header::ETAG);
        anyhow::ensure!(
            actual_validator == Some(&self.validator),
            "Runtime download range validator changed"
        );
        let range = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .context("Runtime download range has no Content-Range")?
            .to_str()
            .context("Runtime download range has invalid Content-Range")?;
        let (bounds, total) = range
            .strip_prefix("bytes ")
            .and_then(|value| value.split_once('/'))
            .context("Runtime download has malformed Content-Range")?;
        let (start, end) = bounds
            .split_once('-')
            .context("Runtime download has malformed Content-Range")?;
        let start = start.parse::<u64>()?;
        let end = end.parse::<u64>()?;
        let total = total.parse::<u64>()?;
        anyhow::ensure!(
            start == self.offset
                && end >= start
                && end.checked_add(1).is_some_and(|next| next <= total)
                && total == self.total
                && response.content_length() == Some(end - start + 1),
            "Runtime download range does not match the retained prefix"
        );
        Ok(end)
    }
}

fn retry_delay(attempt: usize, remaining: std::time::Duration) -> std::time::Duration {
    crate::core::http::retry_backoff(
        std::time::Duration::from_millis(100),
        u32::try_from(attempt).unwrap_or(u32::MAX),
    )
    .min(remaining)
}

// Callers validate the vendor URL before entering this helper. Every request,
// including a range retry, retains the public-address redirect policy.
pub(super) async fn request_runtime_download(
    _client: &reqwest::Client,
    url: &str,
    resume: Option<ResumeRequest>,
) -> Result<reqwest::Response> {
    if let Some(resume) = resume {
        crate::core::http::fetch_public_download_with_range(
            url,
            GITHUB_USER_AGENT,
            resume.offset,
            resume.validator,
        )
        .await
    } else {
        crate::core::http::fetch_public_download(url, GITHUB_USER_AGENT).await
    }
}

/// Number of attempts for one runtime artifact download: the initial try plus
/// two bounded retries cover transient status, connection and body failures without turning a
/// persistent failure into an unbounded loop.
const MAX_DOWNLOAD_ATTEMPTS: usize = 3;

/// Mid-stream failures that are safe to retry: read stalls, incomplete bodies,
/// decode faults, and retryable transport errors. HTTP status errors and
/// checksum mismatches are never retried here.
fn is_retryable_download_stream_error(error: &reqwest::Error) -> bool {
    error.is_timeout()
        || error.is_body()
        || error.is_decode()
        || crate::core::http::is_retryable_error(error)
}

/// Connect-phase failures that are safe to retry.
///
/// The download URL is resolved with our own deadline (`tokio::time::timeout`,
/// which returns `Elapsed` when the deadline elapses:
/// "Requires a Future to complete before the specified duration has elapsed. If
/// the future completes before the duration has elapsed, then the completed
/// value is returned. Otherwise, an error is returned and the future is
/// canceled", <https://docs.rs/tokio/latest/tokio/time/fn.timeout.html>). A
/// resolution that runs past that deadline on a loaded host must not consume the
/// whole row: the request is an idempotent GET for an immutable archive, so it
/// shares the body retry budget.
///
/// Local validation failures (for example a resolved address that is not
/// public) carry none of the retryable types and stay fatal, so a retry can
/// never mask a refusal.
pub(super) fn is_retryable_connect_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if cause.is::<tokio::time::error::Elapsed>() {
            return true;
        }
        if let Some(http) = cause.downcast_ref::<reqwest::Error>() {
            return http.is_timeout()
                || http.is_connect()
                || http.is_body()
                || crate::core::http::is_retryable_error(http);
        }
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
    })
}

const DOWNLOAD_HEARTBEAT_PERIOD: std::time::Duration = std::time::Duration::from_secs(30);
/// Minimum bytes expected within one heartbeat window before a larger
/// runtime download is treated as stalled and retried on a fresh connection.
/// 256 KiB per 30s (~8.5 KiB/s) catches degraded CDN trickles while leaving
/// small downloads unaffected.
const DOWNLOAD_LOW_SPEED_MIN_BYTES: u64 = 256 * 1024;
/// Overall wall-clock budget for a single runtime artifact download across
/// all attempts, redirects, and retries so a slow trickle cannot hang forever.
const DOWNLOAD_OVERALL_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(20);

/// Stream a runtime artifact body into a same-filesystem temporary file with
/// bounded retry for transient mid-stream failures and low-speed stalls.
///
/// A broken or stalled body is resumed only under a strong HTTP validator and
/// an exact range response. The caller verifies the digest before persisting `dest`.
pub(super) async fn stream_runtime_download_to_temp<D, F, Fut>(
    host: &str,
    request: F,
    dest: &Path,
) -> Result<(tempfile::TempPath, String)>
where
    D: Digest + Default,
    F: FnMut(Option<ResumeRequest>) -> Fut,
    Fut: std::future::Future<Output = Result<reqwest::Response>>,
{
    stream_runtime_download_to_temp_with_limits::<D, F, Fut>(
        host,
        request,
        dest,
        DOWNLOAD_HEARTBEAT_PERIOD,
        DOWNLOAD_LOW_SPEED_MIN_BYTES,
        DOWNLOAD_OVERALL_TIMEOUT,
    )
    .await
}

#[cfg(test)]
pub(super) async fn stream_runtime_download_to_temp_with_low_speed<D, F, Fut>(
    host: &str,
    request: F,
    dest: &Path,
    heartbeat_period: std::time::Duration,
    low_speed_min_bytes: u64,
) -> Result<(tempfile::TempPath, String)>
where
    D: Digest + Default,
    F: FnMut(Option<ResumeRequest>) -> Fut,
    Fut: std::future::Future<Output = Result<reqwest::Response>>,
{
    stream_runtime_download_to_temp_with_limits::<D, F, Fut>(
        host,
        request,
        dest,
        heartbeat_period,
        low_speed_min_bytes,
        DOWNLOAD_OVERALL_TIMEOUT,
    )
    .await
}

pub(super) async fn stream_runtime_download_to_temp_with_limits<D, F, Fut>(
    host: &str,
    mut request: F,
    dest: &Path,
    heartbeat_period: std::time::Duration,
    low_speed_min_bytes: u64,
    overall_timeout: std::time::Duration,
) -> Result<(tempfile::TempPath, String)>
where
    D: Digest + Default,
    F: FnMut(Option<ResumeRequest>) -> Fut,
    Fut: std::future::Future<Output = Result<reqwest::Response>>,
{
    use futures::StreamExt;
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};

    let overall_deadline = tokio::time::Instant::now() + overall_timeout;
    let remaining_budget = || -> Result<std::time::Duration> {
        overall_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Runtime download from {host} exceeded the {}s overall deadline",
                    overall_timeout.as_secs()
                )
            })
    };

    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;
    let label = dest.file_name().map_or_else(
        || "download".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );

    let temporary = tempfile::Builder::new()
        .prefix(".download-")
        .tempfile_in(parent)
        .with_context(|| format!("Failed to create temporary download for {}", dest.display()))?;
    let (std_file, temporary_path) = temporary.into_parts();
    let mut file = tokio::fs::File::from_std(std_file);
    let mut downloaded: u64 = 0;
    let mut hasher = D::default();
    let mut representation: Option<(u64, reqwest::header::HeaderValue)> = None;
    let mut resume: Option<ResumeRequest> = None;

    for attempt in 0..MAX_DOWNLOAD_ATTEMPTS {
        let attempt_budget = remaining_budget()?;
        let requested = resume.clone();
        let started = tokio::time::Instant::now();
        tracing::info!(
            attempt = attempt + 1,
            host,
            "Runtime download request started"
        );
        let response = match tokio::time::timeout(attempt_budget, request(requested.clone())).await
        {
            Ok(Ok(response)) => response,
            Err(_) => {
                anyhow::bail!(
                    "Runtime download from {host} exceeded the {}s overall deadline",
                    overall_timeout.as_secs()
                );
            }
            Ok(Err(error)) => {
                if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS && is_retryable_connect_error(&error) {
                    tracing::warn!(
                        attempt = attempt + 1,
                        host,
                        "Runtime download connection failed; retrying bounded download"
                    );
                    tokio::time::sleep(retry_delay(attempt, remaining_budget()?)).await;
                    continue;
                }
                return Err(error).with_context(|| format!("Failed to connect to {host}"));
            }
        };

        tracing::info!(
            attempt = attempt + 1,
            host,
            status = response.status().as_u16(),
            elapsed_ms = started.elapsed().as_millis(),
            "Runtime download headers received"
        );
        if !response.status().is_success() {
            let status = response.status();
            if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS && crate::core::http::is_retryable_status(status)
            {
                drop(response);
                tracing::warn!(
                    attempt = attempt + 1,
                    host,
                    %status,
                    "Runtime download status failed; retrying bounded download"
                );
                tokio::time::sleep(retry_delay(attempt, remaining_budget()?)).await;
                continue;
            }
            if status.as_u16() == 404 {
                anyhow::bail!(
                    "Version not found (404). Check available versions with: omg list --available"
                );
            }
            anyhow::bail!("Download failed: HTTP {status}");
        }

        anyhow::ensure!(
            response
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .is_none_or(|encoding| encoding == "identity"),
            "Runtime download must use identity content encoding"
        );

        let partial_end = match (requested.as_ref(), response.status().as_u16()) {
            (_, 200) => {
                file.set_len(0).await.context("Failed to reset download")?;
                file.seek(SeekFrom::Start(0))
                    .await
                    .context("Failed to rewind download")?;
                downloaded = 0;
                hasher = D::default();
                let total = response.content_length();
                let validator = response
                    .headers()
                    .get(reqwest::header::ETAG)
                    .filter(|value| {
                        value.to_str().is_ok_and(|text| {
                            text.len() >= 2 && text.starts_with('"') && text.ends_with('"')
                        })
                    })
                    .cloned();
                representation = total.zip(validator);
                None
            }
            (Some(expected), 206) => Some(expected.validate_response(&response)?),
            (None, 206) => anyhow::bail!("Unexpected partial runtime download response"),
            _ => anyhow::bail!("Unexpected successful runtime download status"),
        };

        let total_size = representation.as_ref().map_or_else(
            || response.content_length().unwrap_or(0),
            |(total, _)| *total,
        );
        anyhow::ensure!(
            total_size <= MAX_RUNTIME_DOWNLOAD_BYTES,
            "Runtime download declares {total_size} bytes, exceeding the {MAX_RUNTIME_DOWNLOAD_BYTES}-byte limit"
        );
        let task = ProgressTask::start(&TaskSpec {
            label: label.clone(),
            kind: TaskKind::Bytes {
                total: (total_size > 0).then_some(total_size),
            },
            accent: Accent::Network,
        });
        task.set_position(downloaded);
        let mut stream = response.bytes_stream();
        let mut received_this_attempt: u64 = 0;
        let mut last_heartbeat_bytes: u64 = 0;
        let mut stalled = false;
        let mut failure: Option<reqwest::Error> = None;
        let mut heartbeat = tokio::time::interval_at(
            tokio::time::Instant::now() + heartbeat_period,
            heartbeat_period,
        );
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tracing::info!(
            attempt = attempt + 1,
            host,
            downloaded,
            "Runtime download body started"
        );

        loop {
            let item = tokio::select! {
                item = stream.next() => item,
                () = tokio::time::sleep_until(overall_deadline) => {
                    anyhow::bail!(
                        "Runtime download from {host} exceeded the {}s overall deadline",
                        overall_timeout.as_secs()
                    );
                }
                _ = heartbeat.tick() => {
                    let window_bytes = received_this_attempt.saturating_sub(last_heartbeat_bytes);
                    last_heartbeat_bytes = received_this_attempt;
                    tracing::info!(attempt = attempt + 1, host, bytes_received = received_this_attempt, window_bytes, downloaded, elapsed_ms = started.elapsed().as_millis(), "Runtime download body progress");
                    let remaining_exceeds_floor = total_size == 0
                        || total_size.saturating_sub(downloaded) > low_speed_min_bytes;
                    if low_speed_min_bytes > 0
                        && remaining_exceeds_floor
                        && window_bytes < low_speed_min_bytes
                    {
                        stalled = true;
                        break;
                    }
                    continue;
                }
            };
            let Some(item) = item else { break };
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            };
            let next_size = bounded_download_size(downloaded, chunk.len())?;
            if let Some((total, _)) = &representation {
                anyhow::ensure!(
                    next_size <= *total,
                    "Runtime download exceeds the declared length"
                );
            }
            file.write_all(&chunk)
                .await
                .context("Error writing to file")?;

            hasher.update(&chunk);

            downloaded = next_size;
            received_this_attempt += u64::try_from(chunk.len())?;
            task.set_position(downloaded);
        }

        if stalled {
            drop(stream);
            if attempt + 1 >= MAX_DOWNLOAD_ATTEMPTS {
                anyhow::bail!(
                    "Runtime download from {host} stalled below minimum throughput ({low_speed_min_bytes} bytes per {}s)",
                    heartbeat_period.as_secs()
                );
            }
            resume = ResumeRequest::from_prefix(representation.as_ref(), downloaded);
            let next_attempt = attempt + 1;
            let retained_bytes = resume.as_ref().map_or(0, |range| range.offset);
            tracing::warn!(
                attempt = next_attempt,
                host,
                bytes_received = received_this_attempt,
                retained_bytes,
                "Runtime download stalled below minimum throughput; retrying bounded download"
            );
            tokio::time::sleep(retry_delay(attempt, remaining_budget()?)).await;
            continue;
        }

        if let Some(error) = failure {
            if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS && is_retryable_download_stream_error(&error) {
                resume = ResumeRequest::from_prefix(representation.as_ref(), downloaded);
                tracing::warn!(
                    attempt = attempt + 1,
                    host,
                    bytes_received = received_this_attempt,
                    retained_bytes = resume.as_ref().map_or(0, |range| range.offset),
                    "Runtime download body failed; retrying bounded download"
                );
                tokio::time::sleep(retry_delay(attempt, remaining_budget()?)).await;
                continue;
            }
            return Err(error).context("Error downloading chunk");
        }

        if let Some((total, _)) = &representation {
            if let Some(end) = partial_end {
                anyhow::ensure!(
                    downloaded == end + 1,
                    "Runtime download partial body does not match Content-Range"
                );
                if downloaded < *total && attempt + 1 < MAX_DOWNLOAD_ATTEMPTS {
                    resume = ResumeRequest::from_prefix(representation.as_ref(), downloaded);
                    continue;
                }
            }
            anyhow::ensure!(
                downloaded == *total,
                "Runtime download ended before the declared length"
            );
        }

        file.flush()
            .await
            .with_context(|| format!("Failed to flush download to: {}", dest.display()))?;
        file.sync_all()
            .await
            .with_context(|| format!("Failed to sync download to: {}", dest.display()))?;
        drop(file);
        tracing::info!(
            attempt = attempt + 1,
            host,
            downloaded,
            elapsed_ms = started.elapsed().as_millis(),
            "Runtime download body complete"
        );

        let digest = hex::encode(hasher.finalize());
        task.finish(Outcome::Done);
        return Ok((temporary_path, digest));
    }
    unreachable!("final download attempt always returns")
}

pub(super) fn bounded_download_size(downloaded: u64, chunk_size: usize) -> Result<u64> {
    let next = downloaded
        .checked_add(u64::try_from(chunk_size).context("Download chunk size does not fit u64")?)
        .context("Runtime download byte count overflowed")?;
    anyhow::ensure!(
        next <= MAX_RUNTIME_DOWNLOAD_BYTES,
        "Runtime download exceeded the {MAX_RUNTIME_DOWNLOAD_BYTES}-byte limit"
    );
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn backoff_stays_within_the_remaining_budget() {
        assert_eq!(
            retry_delay(0, Duration::from_secs(1)),
            Duration::from_millis(100)
        );
        assert_eq!(
            retry_delay(1, Duration::from_millis(20)),
            Duration::from_millis(20)
        );
        assert_eq!(retry_delay(1, Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn only_incomplete_validated_prefixes_are_resumable() {
        let representation = (10, reqwest::header::HeaderValue::from_static("\"v1\""));
        assert!(ResumeRequest::from_prefix(None, 3).is_none());
        for offset in [0, 10, 11] {
            assert!(ResumeRequest::from_prefix(Some(&representation), offset).is_none());
        }
        let request = ResumeRequest::from_prefix(Some(&representation), 3)
            .expect("non-empty validated prefix");
        assert_eq!(request.offset, 3);
        assert_eq!(request.total, 10);
        assert_eq!(request.validator, representation.1);
    }
}
