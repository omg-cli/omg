//! Common utilities for runtime managers
//!
//! Shared functionality for downloading, extracting, and managing runtime versions.

use crate::core::http::BoundedResponseExt;
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};

use crate::cli::{
    progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec},
    style,
};
use crate::core::archive::stripped_archive_path;

pub(crate) const GITHUB_USER_AGENT: &str = "omg-package-manager/0.1";
const MAX_RUNTIME_DOWNLOAD_BYTES: u64 = 1024 * 1024 * 1024;

/// Parse one key from `/etc/os-release` content (`ID`, `VERSION_ID`, `ID_LIKE`),
/// delegating to `core::env::distro::parse_os_release` per `os-release(5)`.
#[cfg(test)]
pub(crate) fn os_release_field(content: &str, key: &str) -> String {
    crate::core::env::distro::parse_os_release(content)
        .remove(key)
        .unwrap_or_default()
}

/// Read and parse `/etc/os-release` (falling back to `/usr/lib/os-release`
/// per `os-release(5)`) into a key-value map.
pub(crate) fn read_os_release_map() -> std::io::Result<std::collections::HashMap<String, String>> {
    let content = crate::core::env::distro::read_os_release()?;
    Ok(crate::core::env::distro::parse_os_release(&content))
}

#[derive(Debug, Deserialize)]
pub(crate) struct GithubRelease {
    pub(crate) tag_name: String,
    #[serde(default)]
    pub(crate) prerelease: bool,
    #[serde(default)]
    pub(crate) assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GithubAsset {
    pub(crate) name: String,
    pub(crate) browser_download_url: Option<String>,
    pub(crate) digest: Option<String>,
}

/// Diagnostic message when a GitHub response indicates the API rate limit is
/// exhausted, so callers surface specific remediation instead of a bare 403.
fn github_rate_limit_diagnostic(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Option<String> {
    if !matches!(status.as_u16(), 403 | 429) {
        return None;
    }
    let remaining = headers.get("x-ratelimit-remaining")?;
    if remaining.to_str().ok()? != "0" {
        return None;
    }
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    Some(format!(
        "GitHub API rate limit exhausted (HTTP {status}, X-RateLimit-Remaining: 0, \
         X-RateLimit-Reset: {reset}); wait for the limit window to reset"
    ))
}

/// Fetch GitHub releases with explicit pagination bounds.
///
/// Pages are requested in order until a page is short, `stop_when` matches a
/// release, or `max_pages` is reached. HTTP and parse failures identify the
/// source URL.
pub(crate) async fn fetch_github_releases<F>(
    client: &reqwest::Client,
    releases_url: &str,
    per_page: u32,
    max_pages: u32,
    stop_when: F,
) -> Result<Vec<GithubRelease>>
where
    F: Fn(&GithubRelease) -> bool,
{
    let mut releases = Vec::new();
    for page in 1..=max_pages {
        let response = client
            .get(format!("{releases_url}?per_page={per_page}&page={page}"))
            .header("User-Agent", GITHUB_USER_AGENT)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("Failed to fetch GitHub releases from {releases_url}"))?;

        if let Some(diagnostic) =
            github_rate_limit_diagnostic(response.status(), response.headers())
        {
            anyhow::bail!("{diagnostic}");
        }

        let page_releases: Vec<GithubRelease> = response
            .error_for_status()
            .with_context(|| format!("GitHub releases request failed: {releases_url}"))?
            .bounded_json()
            .await
            .with_context(|| format!("Failed to parse GitHub releases payload: {releases_url}"))?;
        let short = page_releases.len() < per_page as usize;
        let stop = page_releases.iter().any(&stop_when);
        releases.extend(page_releases);
        if short || stop {
            break;
        }
    }
    Ok(releases)
}

pub(crate) fn host_os_tag(
    runtime: &str,
    linux: &'static str,
    macos: &'static str,
) -> Result<&'static str> {
    match std::env::consts::OS {
        "linux" => Ok(linux),
        "macos" => Ok(macos),
        other => anyhow::bail!("Unsupported operating system for {runtime}: {other}"),
    }
}

/// Return whether Unix `st_mode` grants no group or other permission bits (`0o077`).
#[cfg(unix)]
#[must_use]
#[expect(
    clippy::verbose_bit_mask,
    reason = "POSIX 0o077 octal mask directly expresses group/other permission bits"
)]
pub(super) const fn is_owner_only_mode(mode: u32) -> bool {
    mode & 0o077 == 0
}

/// Walk-time `fstat(2)` identity tuple `(dev, ino, ctime, ctime_nsec, mode, len)`
/// for TOCTOU verification during file reads and tree hashing (`stat(2)`, CWE-367).
/// Never persisted in digest strings.
#[cfg(unix)]
#[must_use]
pub(super) fn fstat_identity(metadata: &fs::Metadata) -> (u64, u64, i64, i64, u32, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (
        metadata.dev(),
        metadata.ino(),
        metadata.ctime(),
        metadata.ctime_nsec(),
        metadata.mode(),
        metadata.len(),
    )
}

pub(crate) fn host_arch_tag(
    runtime: &str,
    x86_64: &'static str,
    aarch64: &'static str,
) -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(x86_64),
        "aarch64" => Ok(aarch64),
        other => anyhow::bail!("Unsupported architecture for {runtime}: {other}"),
    }
}

/// Default size bound (16 KiB) for small checksum or detached-signature sidecars.
pub(crate) const MAX_SIDECAR_BYTES: usize = 16 * 1024;
const MAX_STAGED_BINARY_SEARCH_DEPTH: usize = 8;
const MAX_STAGED_BINARY_SEARCH_ENTRIES: usize = 50_000;

/// Compute the relative path from directory `from` to `to` for an internal
/// staging symlink.
///
/// Rejects mixed absolute/relative inputs and `..` traversal components so
/// callers cannot accidentally synthesize an escaping link (CWE-367).
pub(crate) fn pathdiff_relative(from: &Path, to: &Path) -> Result<PathBuf> {
    use std::path::Component;

    anyhow::ensure!(
        from.is_absolute() == to.is_absolute(),
        "Cannot compute relative path between mismatched roots: {} -> {}",
        from.display(),
        to.display()
    );
    fn clean(path: &Path) -> Result<Vec<Component<'_>>> {
        let mut parts = Vec::new();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    anyhow::bail!(
                        "Refusing to compute relative path with parent traversal: {}",
                        path.display()
                    );
                }
                other => parts.push(other),
            }
        }
        Ok(parts)
    }
    let from_parts = clean(from)?;
    let to_parts = clean(to)?;
    let shared = from_parts
        .iter()
        .zip(&to_parts)
        .take_while(|(a, b)| a == b)
        .count();
    #[cfg(windows)]
    if from.is_absolute() && shared == 0 {
        anyhow::bail!(
            "Cannot compute relative path across distinct path prefixes: {} -> {}",
            from.display(),
            to.display()
        );
    }
    let mut relative = PathBuf::new();
    for _ in &from_parts[shared..] {
        relative.push("..");
    }
    for component in &to_parts[shared..] {
        relative.push(component.as_os_str());
    }
    if relative.as_os_str().is_empty() {
        relative.push(".");
    }
    Ok(relative)
}

/// Parse and pin a remote URL to `https://{expected_host}` with no explicit
/// port, credentials, query string, or fragment, and an optional required path
/// prefix. When `allow_test_loopback` is true and [`crate::core::paths::test_mode()`]
/// is active, plain `http://` loopback URLs (`localhost`, `127.0.0.1`, `[::1]`)
/// are accepted while still rejecting credentials, queries, and fragments.
pub(crate) fn validate_pinned_https_url(
    raw_url: &str,
    expected_host: &str,
    required_path_prefix: Option<&str>,
    allow_test_loopback: bool,
    context: &str,
) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw_url).with_context(|| format!("Invalid {context} URL"))?;
    anyhow::ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "{context} URL must not contain credentials, query parameters, or fragments"
    );
    if allow_test_loopback
        && crate::core::paths::test_mode()
        && url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            bare.eq_ignore_ascii_case("localhost")
                || bare
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    {
        return Ok(url);
    }
    let prefix_ok = required_path_prefix.is_none_or(|prefix| url.path().starts_with(prefix));
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str() == Some(expected_host)
            && url.port().is_none()
            && prefix_ok,
        "{context} URL must be under https://{expected_host}{}",
        required_path_prefix.unwrap_or("")
    );
    Ok(url)
}

/// Pin a GitHub release asset URL to its exact `owner/repo`, `tag`, and
/// `asset_name` under `https://github.com/` (rejecting redirects/queries/
/// fragments/credentials and cross-repo substitution).
pub(crate) fn ensure_github_asset_url(
    url: &str,
    repo: &str,
    tag: &str,
    asset_name: &str,
) -> Result<()> {
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.contains(['/', '\\', '?', '#', '\0'])
            && !segment
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
    };
    let (owner, name) = repo
        .split_once('/')
        .context("GitHub repository must be in owner/repo form")?;
    anyhow::ensure!(
        valid_segment(owner) && valid_segment(name),
        "Invalid GitHub repository coordinate: {repo:?}"
    );
    anyhow::ensure!(valid_segment(tag), "Invalid GitHub release tag: {tag:?}");
    anyhow::ensure!(
        valid_segment(asset_name),
        "Invalid GitHub release asset name: {asset_name:?}"
    );
    crate::core::http::validate_download_url(url)?;
    let expected = format!("https://github.com/{repo}/releases/download/{tag}/{asset_name}");
    let expected_encoded_plus = tag.contains('+').then(|| {
        format!(
            "https://github.com/{repo}/releases/download/{}/{asset_name}",
            tag.replace('+', "%2B")
        )
    });
    anyhow::ensure!(
        url == expected || expected_encoded_plus.as_deref() == Some(url),
        "GitHub release asset URL does not match expected {repo} release {tag}"
    );
    Ok(())
}

/// Find a regular file named `binary_name` beneath `root`, returning the
/// shallowest match (tie-breaking lexicographically).
///
/// Inspects `DirEntry::file_type()` directly and skips symlinks so link cycles
/// or escaping symlinks are never followed (CWE-367).
pub(crate) fn find_staged_binary(root: &Path, binary_name: &str) -> Result<Option<PathBuf>> {
    validate_download_filename(binary_name)?;
    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("Failed to inspect staging root: {}", root.display()))?;
    anyhow::ensure!(
        root_meta.is_dir() && !root_meta.file_type().is_symlink(),
        "Staging root is not a real directory: {}",
        root.display()
    );
    let target_name = std::ffi::OsStr::new(binary_name);
    let mut candidates: Vec<(usize, PathBuf)> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .with_context(|| format!("Failed to read staging directory: {}", dir.display()))?
        {
            visited += 1;
            anyhow::ensure!(
                visited <= MAX_STAGED_BINARY_SEARCH_ENTRIES,
                "Staged binary search exceeded its entry budget"
            );
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                if depth < MAX_STAGED_BINARY_SEARCH_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if file_type.is_file() && entry.file_name() == target_name {
                candidates.push((depth, path));
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(candidates.into_iter().next().map(|(_, path)| path))
}

/// Fetch a small checksum or detached-signature sidecar over pinned-DNS HTTPS
/// while enforcing a strict byte limit on both `Content-Length` and the
/// streamed body.
pub(crate) async fn download_bounded_sidecar(
    url: &str,
    max_bytes: usize,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    crate::core::http::validate_download_url(url)?;
    let redacted = crate::core::http::redact_url(url);
    let response = crate::core::http::fetch_public_download_with_timeout(
        url,
        GITHUB_USER_AGENT,
        Some(timeout),
    )
    .await
    .with_context(|| format!("Failed to fetch sidecar from {redacted}"))?
    .error_for_status()
    .map_err(reqwest::Error::without_url)
    .with_context(|| format!("Sidecar request failed: {redacted}"))?;

    crate::core::http::bounded_metadata_body_with_limit(response, max_bytes)
        .await
        .with_context(|| format!("Failed to read sidecar body from {redacted}"))
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Bounded decompression
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Maximum accepted decompressed size for untrusted archive payloads (2 GiB).
///
/// The bound is enforced *while* bytes are produced, so a decompression bomb
/// aborts with an error instead of exhausting memory before a post-hoc size
/// check can run.
pub(crate) const MAX_DECOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Reader that enforces a decompressed-size budget while streaming.
///
/// Every read that would push the cumulative output past `budget` fails with
/// [`ErrorKind::InvalidData`], so downstream consumers never buffer more than
/// the budget.
pub(crate) struct BudgetedReader<R> {
    inner: R,
    remaining: u64,
    limit: u64,
}

impl<R> BudgetedReader<R> {
    /// Explicit finite budget: ordinary archives use [`MAX_DECOMPRESSED_BYTES`].
    /// Authenticated larger components can select a separate bound; tests use
    /// small budgets without gigabyte allocations.
    pub(crate) fn new(inner: R, budget: u64) -> Self {
        Self {
            inner,
            remaining: budget,
            limit: budget,
        }
    }
}

impl<R: Read> Read for BudgetedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Never ask the underlying decoder for more than `remaining + 1` bytes
        // at once so `read_to_end`/`read_to_string` cannot over-decompress past
        // the configured byte budget in a single oversized buffer.
        let max_read = usize::try_from(self.remaining.saturating_add(1))
            .map_or(buf.len(), |cap| cap.min(buf.len()));
        let read = self.inner.read(&mut buf[..max_read])?;
        let read_u64 = u64::try_from(read).unwrap_or(u64::MAX);
        if read_u64 > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed data exceeds the configured limit of {} bytes",
                    self.limit
                ),
            ));
        }
        self.remaining -= read_u64;
        Ok(read)
    }
}

/// In-memory sink that refuses to grow past a decompressed-size budget.
///
/// The sink errors as soon as the budget is exhausted, so decompression stops
/// before the backing file or buffer can grow past the cap.
pub(crate) struct BudgetedWriter<W> {
    inner: W,
    remaining: u64,
    limit: u64,
}

impl<W> BudgetedWriter<W> {
    pub(crate) fn new(inner: W, budget: u64) -> Self {
        Self::with_limit(inner, budget, budget)
    }

    fn with_limit(inner: W, remaining: u64, limit: u64) -> Self {
        Self {
            inner,
            remaining,
            limit,
        }
    }

    /// The configured maximum budget, for callers that delegate the choice.
    #[cfg(feature = "arch")]
    pub(crate) const fn max_budget() -> u64 {
        MAX_DECOMPRESSED_BYTES
    }

    fn remaining(&self) -> u64 {
        self.remaining
    }

    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for BudgetedWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let length = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        if length > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("decompressed archive exceeds the {} byte limit", self.limit),
            ));
        }
        let written = self.inner.write(buffer)?;
        self.remaining = self
            .remaining
            .saturating_sub(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Decode the entire XZ stream before trusting its tar entries. Draining the
/// reader verifies block checks and the footer even when the caller needs only
/// a subset of archive members. Bound decoder memory independently of output.
pub(crate) fn decode_xz_to<R: Read, W: Write>(input: R, output: &mut W) -> io::Result<u64> {
    const DECODER_MEMORY_KIB: u32 = 256 * 1024;
    let mut decoder = lzma_rust2::XzReader::new_mem_limit(input, true, DECODER_MEMORY_KIB);
    io::copy(&mut decoder, output)
}

fn copy_with_budget<R: Read, W: Write>(
    reader: &mut R,
    writer: W,
    remaining: &mut u64,
    limit: u64,
) -> std::io::Result<u64> {
    let mut budgeted = BudgetedWriter::with_limit(writer, *remaining, limit);
    let result = std::io::copy(reader, &mut budgeted);
    *remaining = budgeted.remaining();
    result
}

/// Validate that an upstream-supplied archive name is exactly one ordinary
/// filename component before it is joined beneath a local download directory.
pub(crate) fn validate_download_filename(filename: &str) -> Result<&str> {
    let mut components = Path::new(filename).components();
    anyhow::ensure!(
        matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none()
            && !filename.contains('\\')
            && !filename.contains('\0'),
        "Invalid vendor download filename: {filename:?}"
    );
    Ok(filename)
}

/// Validate a strong HTTP entity-tag per RFC 9110 §8.8.3 (`DQUOTE *etagc DQUOTE`,
/// where `etagc = %x21 / %x23-7E / obs-text`). Weak tags (`W/"..."`), inner
/// quotes, spaces, and control characters are rejected so `If-Range` resumes
/// only under a valid strong validator (RFC 9110 §13.1.5).
fn is_strong_etag(value: &reqwest::header::HeaderValue) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2
        && bytes.first() == Some(&b'"')
        && bytes.last() == Some(&b'"')
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80)
}

#[derive(Clone)]
struct ResumeRequest {
    offset: u64,
    total: u64,
    validator: reqwest::header::HeaderValue,
}

// Callers validate the vendor URL before entering this helper. Every request,
// including a range retry, retains the public-address redirect policy.
async fn request_runtime_download(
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
fn is_retryable_connect_error(error: &anyhow::Error) -> bool {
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
async fn stream_runtime_download_to_temp<D, F, Fut>(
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

async fn stream_runtime_download_to_temp_with_limits<D, F, Fut>(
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
                    // Local Debian sweep lane (run-mfY0GF) failed the Go row with
                    // "Failed to connect to go.dev: deadline has elapsed" while the
                    // host was loaded: our DNS deadline expired before any byte
                    // moved. Retry inside the same bounded budget the body uses.
                    tracing::warn!(
                        attempt = attempt + 1,
                        host,
                        "Runtime download connection failed; retrying bounded download"
                    );
                    tokio::time::sleep(
                        crate::core::http::retry_backoff(
                            std::time::Duration::from_millis(100),
                            u32::try_from(attempt).unwrap_or(u32::MAX),
                        )
                        .min(remaining_budget()?),
                    )
                    .await;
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
                tokio::time::sleep(
                    crate::core::http::retry_backoff(
                        std::time::Duration::from_millis(100),
                        u32::try_from(attempt).unwrap_or(u32::MAX),
                    )
                    .min(remaining_budget()?),
                )
                .await;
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
                    .filter(|value| is_strong_etag(value))
                    .cloned();
                representation = total.zip(validator);
                None
            }
            (Some(expected), 206) => {
                let actual_validator = response.headers().get(reqwest::header::ETAG);
                anyhow::ensure!(
                    actual_validator == Some(&expected.validator),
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
                    start == expected.offset
                        && end >= start
                        && end.checked_add(1).is_some_and(|next| next <= total)
                        && total == expected.total
                        && response.content_length() == Some(end - start + 1),
                    "Runtime download range does not match the retained prefix"
                );
                Some(end)
            }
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
            let backoff = crate::core::http::retry_backoff(
                std::time::Duration::from_millis(100),
                u32::try_from(attempt).unwrap_or(u32::MAX),
            );
            let _ = remaining_budget()?;
            resume = representation.as_ref().and_then(|(total, validator)| {
                (downloaded > 0 && downloaded < *total).then(|| ResumeRequest {
                    offset: downloaded,
                    total: *total,
                    validator: validator.clone(),
                })
            });
            let next_attempt = attempt + 1;
            let retained_bytes = resume.as_ref().map_or(0, |range| range.offset);
            tracing::warn!(
                attempt = next_attempt,
                host,
                bytes_received = received_this_attempt,
                retained_bytes,
                "Runtime download stalled below minimum throughput; retrying bounded download"
            );
            tokio::time::sleep(backoff.min(remaining_budget()?)).await;
            continue;
        }

        if let Some(error) = failure {
            if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS && is_retryable_download_stream_error(&error) {
                resume = representation.as_ref().and_then(|(total, validator)| {
                    (downloaded > 0 && downloaded < *total).then(|| ResumeRequest {
                        offset: downloaded,
                        total: *total,
                        validator: validator.clone(),
                    })
                });
                tracing::warn!(
                    attempt = attempt + 1,
                    host,
                    bytes_received = received_this_attempt,
                    retained_bytes = resume.as_ref().map_or(0, |range| range.offset),
                    "Runtime download body failed; retrying bounded download"
                );
                tokio::time::sleep(
                    crate::core::http::retry_backoff(
                        std::time::Duration::from_millis(100),
                        u32::try_from(attempt).unwrap_or(u32::MAX),
                    )
                    .min(remaining_budget()?),
                )
                .await;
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
                    resume = representation
                        .as_ref()
                        .map(|(total, validator)| ResumeRequest {
                            offset: downloaded,
                            total: *total,
                            validator: validator.clone(),
                        });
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

/// Stage an artifact for a caller's detached-signature verification.
///
/// This shares the bounded transfer and validated resume path with checksum
/// downloads. The returned file is unverified and is deleted on drop. Archives
/// require signature verification before extraction/publication; signing-key
/// bundles require pinned-fingerprint validation before caching.
pub(crate) async fn download_to_temp_for_signature(
    url: &str,
    dest: &Path,
) -> Result<tempfile::TempPath> {
    crate::core::http::validate_download_url(url)?;
    let (temporary_path, _) = stream_runtime_download_to_temp::<Sha256, _, _>(
        &extract_domain(url),
        |resume| request_runtime_download(url, resume),
        dest,
    )
    .await?;
    Ok(temporary_path)
}

async fn download_with_progress_digest<D: Digest + Default>(
    url: &str,
    dest: &Path,
    expected_digest: &str,
) -> Result<()> {
    // Vendor metadata supplies this URL: pin it to TLS on routable hosts so
    // tampered metadata cannot aim downloads at plain HTTP or private
    // network services.
    crate::core::http::validate_download_url(url)?;

    let (temporary_path, actual) = stream_runtime_download_to_temp::<D, _, _>(
        &extract_domain(url),
        |resume| request_runtime_download(url, resume),
        dest,
    )
    .await?;

    // Verify checksum before publishing the download to its final path.
    let expected = expected_digest.trim();
    if !actual.eq_ignore_ascii_case(expected) {
        anyhow::bail!(
            "Checksum mismatch!\n  Expected: {expected}\n  Got: {actual}\n\nThis could indicate a corrupted download or security issue."
        );
    }

    temporary_path
        .persist(dest)
        .map_err(|error| error.error)
        .with_context(|| format!("Failed to finalize download: {}", dest.display()))?;
    Ok(())
}

/// Download a file with progress bar and checksum verification.
pub(crate) async fn download_with_progress(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
) -> Result<()> {
    download_with_progress_digest::<Sha256>(url, dest, expected_sha256).await
}

/// Download a file with progress bar and SHA-512 verification.
///
/// Structural mirror of [`download_with_progress`] for vendors that publish
/// SHA-512 hashes (Microsoft's .NET release metadata).
pub(crate) async fn download_with_progress_sha512(
    url: &str,
    dest: &Path,
    expected_sha512: &str,
) -> Result<()> {
    download_with_progress_digest::<Sha512>(url, dest, expected_sha512).await
}

fn bounded_download_size(downloaded: u64, chunk_size: usize) -> Result<u64> {
    let next = downloaded
        .checked_add(u64::try_from(chunk_size).context("Download chunk size does not fit u64")?)
        .context("Runtime download byte count overflowed")?;
    anyhow::ensure!(
        next <= MAX_RUNTIME_DOWNLOAD_BYTES,
        "Runtime download exceeded the {MAX_RUNTIME_DOWNLOAD_BYTES}-byte limit"
    );
    Ok(next)
}

enum PendingArchiveLink {
    Symbolic { path: PathBuf, target: PathBuf },
    Hard { path: PathBuf, target: PathBuf },
}

pub(crate) fn validate_relative_symlink_target(link_path: &Path, target: &Path) -> Result<()> {
    let mut resolved = link_path
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    for component in target.components() {
        match component {
            std::path::Component::Normal(part) => resolved.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                anyhow::ensure!(
                    resolved.pop(),
                    "Archive symlink escapes the extraction directory: {} -> {}",
                    link_path.display(),
                    target.display()
                );
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                anyhow::bail!(
                    "Archive symlink target must be relative: {} -> {}",
                    link_path.display(),
                    target.display()
                );
            }
        }
    }
    Ok(())
}

fn create_archive_links(links: Vec<PendingArchiveLink>, dest_dir: &Path) -> Result<()> {
    let root = dest_dir.canonicalize()?;
    let mut symbolic_paths = Vec::new();
    for link in links {
        match link {
            PendingArchiveLink::Symbolic { path, target } => {
                // Canonicalize the link's parent directory before creating the
                // symlink so an earlier symlinked ancestor cannot redirect
                // link creation outside `root` (CWE-367).
                let parent = path
                    .parent()
                    .context("Archive symlink has no parent directory")?
                    .canonicalize()
                    .with_context(|| {
                        format!(
                            "Failed to resolve archive symlink parent: {}",
                            path.display()
                        )
                    })?;
                anyhow::ensure!(
                    parent.starts_with(&root),
                    "Archive symlink parent escapes the extraction directory: {}",
                    path.display()
                );
                let safe_path = parent.join(
                    path.file_name()
                        .context("Archive symlink has no filename")?,
                );
                symbolic_paths.push(safe_path.clone());
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &safe_path).with_context(|| {
                    format!(
                        "Failed to create archive symlink {} -> {}",
                        safe_path.display(),
                        target.display()
                    )
                })?;
                #[cfg(not(unix))]
                anyhow::bail!(
                    "Runtime archive contains a symbolic link unsupported on this platform: {}",
                    safe_path.display()
                );
            }
            PendingArchiveLink::Hard { path, target } => {
                let parent = path
                    .parent()
                    .context("Archive hard link has no parent directory")?
                    .canonicalize()
                    .with_context(|| {
                        format!(
                            "Failed to resolve archive hard link parent: {}",
                            path.display()
                        )
                    })?;
                anyhow::ensure!(
                    parent.starts_with(&root),
                    "Archive hard link parent escapes the extraction directory: {}",
                    path.display()
                );
                let safe_path = parent.join(
                    path.file_name()
                        .context("Archive hard link has no filename")?,
                );
                let target = target
                    .canonicalize()
                    .context("Invalid archive hard link target")?;
                anyhow::ensure!(
                    target.starts_with(&root) && fs::symlink_metadata(&target)?.is_file(),
                    "Archive hard link escapes the extraction directory or targets a non-regular file"
                );
                fs::hard_link(&target, &safe_path).with_context(|| {
                    format!(
                        "Failed to create archive hard link {} -> {}",
                        safe_path.display(),
                        target.display()
                    )
                })?;
            }
        }
    }
    for path in symbolic_paths {
        let resolved = path
            .canonicalize()
            .with_context(|| format!("Unresolvable archive symlink: {}", path.display()))?;
        anyhow::ensure!(
            resolved.starts_with(&root),
            "Archive symlink escapes the extraction directory: {}",
            path.display()
        );
    }
    Ok(())
}

/// Selector that maps one untrusted archive entry path to its
/// destination-relative path.
///
/// `None` skips the entry; `Some(relative)` extracts it below the
/// destination directory. Selectors must reject unsafe path components
/// (absolute roots, `..`) with an error instead of mapping them.
pub(crate) type TarEntrySelector<'a> = &'a (dyn Fn(&Path) -> Result<Option<PathBuf>> + 'a);

/// Process every tar entry selected by `select` into `dest_dir`, deferring
/// symlink/hard-link creation until all regular content exists.
///
/// `select` decides which entries are extracted and where they land below
/// `dest_dir`; entries mapping to `None` are skipped. Shared by the
/// whole-runtime extractors and the component extractors so the path, link,
/// and entry-type safety rules cannot drift between them.
fn extract_tar_entries<R: std::io::Read>(
    archive: &mut tar::Archive<R>,
    dest_dir: &Path,
    select: TarEntrySelector<'_>,
    task: &ProgressTask,
) -> Result<()> {
    // Explicitly enforce non-preserving extraction regardless of caller config
    // (CWE-250 / CWE-276 / CWE-732).
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);
    task.set_message("Extracting...");
    let mut pending_links = Vec::new();

    let mut entry_budget = ArchiveEntryBudget::default();
    for entry in archive.entries()? {
        let mut entry = entry?;
        entry.set_preserve_permissions(false);
        entry.set_unpack_xattrs(false);
        #[cfg(unix)]
        entry.set_mask(0o7000);
        let path = entry.path()?;
        entry_budget.charge(&path)?;
        let Some(stripped) = select(&path)? else {
            continue;
        };

        let dest_path = dest_dir.join(&stripped);
        task.set_message(&format!("Extracting: {}", stripped.display()));

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&dest_path)?;
        } else if entry_type.is_file() {
            entry.unpack(&dest_path)?;
        } else if entry_type.is_symlink() {
            let target = entry
                .link_name()?
                .context("Archive symlink is missing its target")?
                .into_owned();
            validate_relative_symlink_target(&stripped, &target)?;
            pending_links.push(PendingArchiveLink::Symbolic {
                path: dest_path,
                target,
            });
        } else if entry_type.is_hard_link() {
            let target = entry
                .link_name()?
                .context("Archive hard link is missing its target")?;
            let target_relative = select(&target)?
                .context("Archive hard link target was excluded by the entry selector")?;
            pending_links.push(PendingArchiveLink::Hard {
                path: dest_path,
                target: dest_dir.join(target_relative),
            });
        } else {
            anyhow::bail!(
                "Unsupported special entry in runtime archive: {}",
                path.display()
            );
        }
    }
    create_archive_links(pending_links, dest_dir)
}

struct ExtractTaskGuard(Option<ProgressTask>);

impl ExtractTaskGuard {
    fn start(archive_path: &Path) -> Self {
        Self(Some(extract_task(archive_path)))
    }

    fn task(&self) -> &ProgressTask {
        self.0.as_ref().expect("extract task guard active")
    }

    fn finish_done(&mut self) {
        if let Some(task) = self.0.take() {
            task.finish(Outcome::Done);
        }
    }
}

impl Drop for ExtractTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.finish(Outcome::Failed);
        }
    }
}

/// Synchronously extract selected entries from a .tar.gz component archive
/// with a bounded decompression budget.
///
/// Also backs whole-runtime extraction: [`extract_tar_gz`] calls this with the
/// default strip selector and [`MAX_DECOMPRESSED_BYTES`].
pub(crate) fn extract_component_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
    budget: u64,
    select: TarEntrySelector<'_>,
) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = open_regular_runtime_archive(archive_path)?;

    let decoder = flate2::read::MultiGzDecoder::new(BufReader::new(file));
    let bounded = BudgetedReader::new(decoder, budget);
    let mut archive = tar::Archive::new(bounded);

    fs::create_dir_all(dest_dir)?;
    extract_tar_entries(&mut archive, dest_dir, select, task_guard.task())?;
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())
        .context("Failed to finalize gzip archive")?;

    task_guard.finish_done();
    Ok(())
}

/// Extract a .tar.gz archive with progress
#[cfg(test)]
pub(crate) async fn extract_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
    strip_components: usize,
) -> Result<()> {
    extract_tar_gz_with_budget(
        archive_path,
        dest_dir,
        strip_components,
        MAX_DECOMPRESSED_BYTES,
    )
    .await
}

/// Extract through the same bounded archive owner with an explicit expansion limit.
/// Callers selecting a larger limit must authenticate the archive first.
#[cfg(test)]
pub(crate) async fn extract_tar_gz_with_budget(
    archive_path: &Path,
    dest_dir: &Path,
    strip_components: usize,
    max_bytes: u64,
) -> Result<()> {
    let archive_path = archive_path.to_path_buf();
    let dest_dir = dest_dir.to_path_buf();

    tokio::task::spawn_blocking(move || {
        let select = |path: &Path| -> Result<Option<PathBuf>> {
            stripped_archive_path(path, strip_components)
        };
        extract_component_tar_gz(&archive_path, &dest_dir, max_bytes, &select)
    })
    .await?
}

/// Extract a .tar.gz archive into an owned staging directory, transferring
/// ownership of `staging` into `spawn_blocking` so cancelling the async task
/// cannot remove the directory while extraction is still writing to it.
pub(crate) async fn extract_tar_gz_staged(
    archive_path: &Path,
    staging: tempfile::TempDir,
    strip_components: usize,
) -> Result<tempfile::TempDir> {
    extract_tar_gz_staged_with_budget(
        archive_path,
        staging,
        strip_components,
        MAX_DECOMPRESSED_BYTES,
    )
    .await
}

/// Extract into owned staging with an explicit decompression budget.
pub(crate) async fn extract_tar_gz_staged_with_budget(
    archive_path: &Path,
    staging: tempfile::TempDir,
    strip_components: usize,
    max_bytes: u64,
) -> Result<tempfile::TempDir> {
    let archive_path = archive_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        let select = |path: &Path| -> Result<Option<PathBuf>> {
            stripped_archive_path(path, strip_components)
        };
        extract_component_tar_gz(&archive_path, staging.path(), max_bytes, &select)?;
        Ok(staging)
    })
    .await?
}

/// Report an archive's byte size and SHA-256 for failure diagnostics.
///
/// Used only on the decompression failure path, where the archive was already
/// checksum-verified at download time; the identity makes "bytes changed after
/// verification" distinguishable from "the decoder rejects this input". The
/// digest streams through a fixed buffer because a runtime archive may be up
/// to [`MAX_RUNTIME_DOWNLOAD_BYTES`], which must not be buffered in a guest.
fn archive_identity(archive_path: &Path) -> (u64, String) {
    use std::io::Read as _;

    let mut file = match open_regular_runtime_archive(archive_path) {
        Ok(file) => file,
        Err(error) => return (0, format!("unreadable: {error:#}")),
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            }
            Err(error) => {
                return (total, format!("unreadable after {total} bytes: {error}"));
            }
        }
    }
    (total, hex::encode(hasher.finalize()))
}

/// Synchronously extract selected entries from a .tar.xz component archive
/// with a bounded decompression budget.
///
/// The bounded output is kept in a same-filesystem temporary file: a valid
/// archive never needs its whole decompressed tar payload on the heap, and an
/// over-budget archive aborts before any output is published. Also backs
/// whole-runtime extraction: [`extract_tar_xz_staged`] calls this with the default
/// strip selector and [`MAX_DECOMPRESSED_BYTES`].
pub(crate) fn extract_component_tar_xz(
    archive_path: &Path,
    dest_dir: &Path,
    budget: u64,
    select: TarEntrySelector<'_>,
) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = open_regular_runtime_archive(archive_path)?;

    task_guard.task().set_message("Decompressing XZ...");

    fs::create_dir_all(dest_dir)?;
    let output = tempfile::tempfile_in(dest_dir).with_context(|| {
        format!(
            "Failed to create temporary XZ output in {}",
            dest_dir.display()
        )
    })?;
    let mut output = BudgetedWriter::new(output, budget);
    if let Err(error) = decode_xz_to(BufReader::new(file), &mut output) {
        // A digest-verified archive that later fails to decode means either the
        // bytes changed after verification or the decoder hit input it cannot
        // represent. Sizes and digests make that decidable from the log alone;
        // see the intermittent Fedora runtime-node-install failure where the
        // download verified but the decode reported a bogus LZ distance.
        let (bytes, digest) = archive_identity(archive_path);
        return Err(anyhow::Error::new(error).context(format!(
            "Failed to decompress XZ archive (archive={} bytes={bytes} sha256={digest})",
            archive_path.display()
        )));
    }
    let mut output = output.into_inner();
    output.seek(SeekFrom::Start(0))?;

    let mut archive = tar::Archive::new(output);
    extract_tar_entries(&mut archive, dest_dir, select, task_guard.task())?;

    task_guard.finish_done();
    Ok(())
}

/// Extract a .tar.xz archive with progress (pure Rust)
#[cfg(test)]
pub(crate) async fn extract_tar_xz(
    archive_path: &Path,
    dest_dir: &Path,
    strip_components: usize,
) -> Result<()> {
    let archive_path = archive_path.to_path_buf();
    let dest_dir = dest_dir.to_path_buf();

    tokio::task::spawn_blocking(move || {
        let select = |path: &Path| -> Result<Option<PathBuf>> {
            stripped_archive_path(path, strip_components)
        };
        extract_component_tar_xz(&archive_path, &dest_dir, MAX_DECOMPRESSED_BYTES, &select)
    })
    .await?
}

/// Extract a .tar.xz archive into an owned staging directory, transferring
/// ownership of `staging` into `spawn_blocking` so cancelling the async task
/// cannot remove the directory while extraction is still writing to it.
pub(crate) async fn extract_tar_xz_staged(
    archive_path: &Path,
    staging: tempfile::TempDir,
    strip_components: usize,
) -> Result<tempfile::TempDir> {
    let archive_path = archive_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        let select = |path: &Path| -> Result<Option<PathBuf>> {
            stripped_archive_path(path, strip_components)
        };
        extract_component_tar_xz(
            &archive_path,
            staging.path(),
            MAX_DECOMPRESSED_BYTES,
            &select,
        )?;
        Ok(staging)
    })
    .await?
}

fn open_regular_runtime_archive(archive_path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = opts
        .open(archive_path)
        .with_context(|| format!("Failed to open archive: {}", archive_path.display()))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Runtime archive is not a regular file: {}",
        archive_path.display()
    );
    Ok(file)
}

fn ensure_removable_version_dir(version_dir: &Path) -> Result<()> {
    let version_meta = fs::symlink_metadata(version_dir).with_context(|| {
        format!(
            "Failed to inspect runtime version directory: {}",
            version_dir.display()
        )
    })?;
    anyhow::ensure!(
        version_meta.is_dir() && !version_meta.file_type().is_symlink(),
        "Refusing to remove symlinked or non-directory runtime path: {}",
        version_dir.display()
    );
    Ok(())
}

fn copy_zip_entry_with_budget<R: Read>(
    reader: &mut R,
    dest_path: &Path,
    remaining_budget: &mut u64,
    budget: u64,
) -> Result<()> {
    let mut outfile = File::create(dest_path)?;
    if let Err(error) = copy_with_budget(reader, &mut outfile, remaining_budget, budget) {
        drop(outfile);
        let _ = fs::remove_file(dest_path);
        return Err(error).context("Runtime ZIP exceeded decompression budget");
    }
    Ok(())
}

fn extract_zip_sync(archive_path: &Path, dest_dir: &Path, strip_components: usize) -> Result<()> {
    extract_zip_sync_with_budget(
        archive_path,
        dest_dir,
        strip_components,
        MAX_DECOMPRESSED_BYTES,
    )
}

fn extract_zip_sync_with_budget(
    archive_path: &Path,
    dest_dir: &Path,
    strip_components: usize,
    budget: u64,
) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = open_regular_runtime_archive(archive_path)?;

    let mut archive = zip::ZipArchive::new(file).context("Failed to read ZIP archive")?;
    task_guard.task().set_message("Extracting...");

    fs::create_dir_all(dest_dir)?;
    let mut remaining_budget = budget;

    let mut entry_budget = ArchiveEntryBudget::default();
    anyhow::ensure!(
        archive.len() <= MAX_ARCHIVE_ENTRIES,
        "Archive contains too many entries"
    );
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let entry_name = file.name()?;
        let path = file
            .enclosed_name()
            .ok_or_else(|| anyhow::anyhow!("Unsafe path in runtime ZIP archive: {entry_name}"))?;
        entry_budget.charge(&path)?;
        let Some(stripped) = stripped_archive_path(&path, strip_components)? else {
            continue;
        };
        if file.is_symlink() {
            anyhow::bail!(
                "Unsupported symlink entry in runtime ZIP archive: {}",
                path.display()
            );
        }

        let dest_path = dest_dir.join(&stripped);
        task_guard
            .task()
            .set_message(&format!("Extracting: {}", stripped.display()));

        if file.is_dir() {
            fs::create_dir_all(&dest_path)?;
        } else {
            fs::create_dir_all(dest_path.parent().unwrap_or(dest_dir))?;
            anyhow::ensure!(
                file.size() <= remaining_budget,
                "decompressed ZIP data exceeds the configured limit of {budget} bytes"
            );
            copy_zip_entry_with_budget(&mut file, &dest_path, &mut remaining_budget, budget)?;

            // Preserve only owner rwx and group/other rx bits on Unix; never
            // restore setuid, setgid, sticky, or group/world-write bits
            // (`0o7022`) from an untrusted archive (CWE-276 / CWE-732).
            #[cfg(unix)]
            if let Some(mode) = file.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dest_path, fs::Permissions::from_mode(mode & 0o755))?;
            }
        }
    }

    task_guard.finish_done();
    Ok(())
}

/// Extract a .zip archive with progress
#[cfg(test)]
pub(crate) async fn extract_zip(
    archive_path: &Path,
    dest_dir: &Path,
    strip_components: usize,
) -> Result<()> {
    let archive_path = archive_path.to_path_buf();
    let dest_dir = dest_dir.to_path_buf();

    tokio::task::spawn_blocking(move || {
        extract_zip_sync(&archive_path, &dest_dir, strip_components)
    })
    .await?
}

/// Extract a .zip archive into an owned staging directory (or a relative
/// subdirectory within it), transferring ownership of `staging` into
/// `spawn_blocking` so cancelling the async task cannot remove the directory
/// while extraction is still writing to it.
pub(crate) async fn extract_zip_staged(
    archive_path: &Path,
    staging: tempfile::TempDir,
    subdir: Option<&Path>,
    strip_components: usize,
) -> Result<tempfile::TempDir> {
    let archive_path = archive_path.to_path_buf();
    let subdir = subdir.map(Path::to_path_buf);

    tokio::task::spawn_blocking(move || {
        let dest_dir = match subdir {
            Some(rel) => staging.path().join(rel),
            None => staging.path().to_path_buf(),
        };
        extract_zip_sync(&archive_path, &dest_dir, strip_components)?;
        Ok(staging)
    })
    .await?
}

/// One shared spinner lane for archive extraction work.
fn extract_task(archive_path: &Path) -> ProgressTask {
    ProgressTask::start(&TaskSpec {
        label: archive_path.file_name().map_or_else(
            || "archive".to_string(),
            |name| name.to_string_lossy().into_owned(),
        ),
        kind: TaskKind::Spinner,
        accent: Accent::System,
    })
}

const INSTALL_MARKER: &str = ".omg-install-complete";

/// Best-effort file removal for leftover archives and stale current links.
/// Failure only wastes cache space or leaves a dangling symlink; the next
/// successful install or activation repairs it.
pub(crate) fn remove_file_best_effort(path: &Path, kind: &str) {
    if let Err(error) = fs::remove_file(path) {
        tracing::debug!("Failed to remove {kind} {}: {error}", path.display());
    }
}

/// Default age threshold (24 hours) for best-effort reaping of crash-orphaned
/// staging directories during [`begin_download`].
const STALE_STAGING_MAX_AGE: std::time::Duration = std::time::Duration::from_hours(24);

/// Own download files until verification and extraction finish.
///
/// Ensures `versions_dir` exists with private `0o700` permissions and performs
/// a non-blocking, best-effort sweep of crash-orphaned staging directories
/// older than 24 hours. The private download directory is removed on ordinary
/// return, error, or task cancellation; concurrent installs never share an
/// archive path even when vendors reuse the same asset filename.
pub(crate) fn begin_download(versions_dir: &Path) -> Result<tempfile::TempDir> {
    crate::core::paths::create_private_data_directory(versions_dir).with_context(|| {
        format!(
            "Failed to create runtime versions directory: {}",
            versions_dir.display()
        )
    })?;
    if let Err(error) = reap_stale_staging_dirs(versions_dir, STALE_STAGING_MAX_AGE) {
        tracing::debug!(
            dir = %versions_dir.display(),
            %error,
            "Skipped best-effort stale staging directory sweep"
        );
    }
    tempfile::Builder::new()
        .prefix(".download-")
        .tempdir_in(versions_dir)
        .context("Failed to create private runtime download directory")
}

/// Remove all contents of `dir` without removing `dir` itself.
///
/// Used when a staged extraction must be retried with a different layout:
/// the staging directory stays put so its same-filesystem atomic publish
/// still holds.
pub(crate) fn clear_dir_contents(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to inspect staging directory {}", dir.display()))?;
    anyhow::ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "Refusing to clear non-directory or symlinked staging path: {}",
        dir.display()
    );
    for entry in
        fs::read_dir(dir).with_context(|| format!("Failed to re-stage {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn optional_existing<T>(result: io::Result<T>, context: &'static str) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context(context),
    }
}

fn is_staging_dir_entry(entry: &fs::DirEntry) -> Result<bool> {
    const STAGING_PREFIXES: &[&str] = &[".download-", ".install-", ".rust-component-"];

    let is_staging = entry.file_name().to_str().is_some_and(|name| {
        STAGING_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    });
    if !is_staging {
        return Ok(false);
    }
    Ok(
        optional_existing(entry.file_type(), "Failed to inspect staging entry")?
            .is_some_and(|file_type| file_type.is_dir() && !file_type.is_symlink()),
    )
}

/// Remove stale crash-orphaned staging directories (`.download-*`, `.install-*`,
/// `.rust-component-*`) older than `max_age` beneath `versions_dir`.
///
/// Safety invariants (`open(2)`, `flock(2)`, `stat(2)`, CWE-367):
/// - Acquires the versions-directory `.mutation.lock` non-blockingly so active
///   mutations are never raced.
/// - Inspects `DirEntry::file_type().is_dir()` (never follows symlinks).
/// - Never touches `*.lock` files, `.security`, `current`, or version dirs.
/// - Opens each candidate directory with `O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK`
///   on Unix and verifies `fstat(2)` `is_dir() && uid == geteuid()` and mtime
///   age `>= max_age` before removal.
fn reap_stale_staging_dirs(versions_dir: &Path, max_age: std::time::Duration) -> Result<usize> {
    match fs::symlink_metadata(versions_dir) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "Runtime versions directory is not a real directory: {}",
                versions_dir.display()
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error).context("Failed to inspect runtime versions directory"),
    }

    // Fast-path pre-check: avoid creating `.mutation.lock` or taking flock(2)
    // when no aged staging directory exists.
    let mut has_stale_candidate = false;
    for entry in fs::read_dir(versions_dir).context("Failed to read runtime versions directory")? {
        let entry = entry?;
        if !is_staging_dir_entry(&entry)? {
            continue;
        }
        if fs::symlink_metadata(entry.path())
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age >= max_age))
        {
            has_stale_candidate = true;
            break;
        }
    }
    if !has_stale_candidate {
        return Ok(0);
    }

    let _mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let dir_fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY | nix::libc::O_NONBLOCK)
            .open(versions_dir)
            .context("Failed to open runtime versions directory")?;
        let dir_meta = dir_fd.metadata()?;
        anyhow::ensure!(
            dir_meta.is_dir() && dir_meta.uid() == nix::unistd::geteuid().as_raw(),
            "Unsafe runtime versions directory ownership"
        );
    }

    let mut reaped = 0usize;
    for entry in fs::read_dir(versions_dir).context("Failed to read runtime versions directory")? {
        let entry = entry?;
        if !is_staging_dir_entry(&entry)? {
            continue;
        }
        let path = entry.path();

        #[cfg(unix)]
        let modified = {
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
            let opened = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY | nix::libc::O_NONBLOCK,
                )
                .open(&path);
            optional_existing(opened, "Failed to open stale staging directory")?
                .map(|candidate| -> Result<Option<std::time::SystemTime>> {
                    let meta = candidate.metadata()?;
                    Ok(
                        (meta.is_dir() && meta.uid() == nix::unistd::geteuid().as_raw())
                            .then(|| meta.modified())
                            .transpose()?,
                    )
                })
                .transpose()?
                .flatten()
        };
        #[cfg(not(unix))]
        let modified = optional_existing(
            fs::symlink_metadata(&path),
            "Failed to inspect stale staging directory",
        )?
        .map(|meta| meta.modified())
        .transpose()?;

        if modified.is_some_and(|m| m.elapsed().is_ok_and(|age| age >= max_age)) {
            let removed = fs::remove_dir_all(&path);
            if optional_existing(removed, "Failed to reap stale staging directory")?.is_some() {
                reaped += 1;
            }
        }
    }
    Ok(reaped)
}

/// Begin a same-filesystem staged runtime install.
///
/// Extraction writes into the returned staging directory, which only becomes
/// the final version directory when [`complete_staged_install`] publishes it
/// after a successful extraction. An interrupted install therefore never
/// leaves a version directory that looks installed.
pub(crate) fn begin_staged_install(versions_dir: &Path) -> Result<tempfile::TempDir> {
    crate::core::paths::create_private_data_directory(versions_dir).with_context(|| {
        format!(
            "Failed to create runtime versions directory: {}",
            versions_dir.display()
        )
    })?;
    tempfile::Builder::new()
        .prefix(".install-")
        .tempdir_in(versions_dir)
        .with_context(|| {
            format!(
                "Failed to create runtime staging directory in {}",
                versions_dir.display()
            )
        })
}

/// Atomically publish a staged runtime installation.
///
/// Writes the completion marker, then renames the staging directory into its
/// final path on the same filesystem. Fails if the final path appeared during
/// staging (for example, a concurrent install).
pub(crate) fn complete_staged_install(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(
        version_dir
            .parent()
            .context("Runtime version has no parent")?,
        ".mutation.lock",
    )?;
    complete_staged_install_with_lease(staging, version_dir, version, &mutation_lease)
}

/// [`complete_staged_install`] for a caller that already holds the versions
/// directory mutation lease. Rust toolchain operations hold one lease across
/// the whole mutation; nested publication must reuse it because flock is not
/// re-entrant within a process.
pub(crate) fn complete_staged_install_with_lease(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    super::security::require_prepared(staging.path(), version_dir)?;
    write_install_marker(staging.path(), version)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staging.path(),
            rustix::fs::CWD,
            version_dir,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .with_context(|| {
            format!(
                "Failed to publish runtime installation at {}",
                version_dir.display()
            )
        })
        .map_err(|error| {
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::EXIST)
                && fs::symlink_metadata(version_dir).is_ok()
                && !is_valid_version_dir(version_dir)
            {
                error.context(blocked_install_destination(version_dir))
            } else {
                error
            }
        })?;
        // Persist the renameat2(2) directory entry to disk.
        crate::core::safe_ops::sync_parent_directory_sync(version_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    anyhow::bail!("Atomic runtime publication is unsupported on this platform")
}

/// Atomically replace a published runtime directory with a staged successor.
///
/// The staging guard owns the retired tree after the exchange. Publication
/// never removes the version path, even if the process exits before cleanup.
/// This does not guarantee durability across power loss.
pub(crate) fn replace_staged_install(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(
        version_dir
            .parent()
            .context("Runtime version has no parent")?,
        ".mutation.lock",
    )?;
    replace_staged_install_with_lease(staging, version_dir, version, &mutation_lease)
}

/// [`replace_staged_install`] for a caller that already holds the mutation
/// lease (see [`complete_staged_install_with_lease`]).
pub(crate) fn replace_staged_install_with_lease(
    staging: &tempfile::TempDir,
    version_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    super::security::require_prepared(staging.path(), version_dir)?;
    write_install_marker(staging.path(), version)?;
    if !is_valid_version_dir(version_dir) {
        anyhow::bail!(
            "Cannot replace missing or invalid runtime version: {}",
            version_dir.display()
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staging.path(),
            rustix::fs::CWD,
            version_dir,
            rustix::fs::RenameFlags::EXCHANGE,
        )
        .with_context(|| {
            format!(
                "Failed to atomically replace runtime version at {}",
                version_dir.display()
            )
        })?;
        // Persist the renameat2(2) RENAME_EXCHANGE directory entry to disk.
        crate::core::safe_ops::sync_parent_directory_sync(version_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    anyhow::bail!("Atomic runtime replacement is unsupported on this platform")
}

/// Copy a directory tree of regular files and directories only.
///
/// Symlinks and special files are rejected so a staged replacement cannot
/// inherit a link that later escapes the published version directory.
pub(crate) fn copy_regular_tree(
    src: &Path,
    dest: &Path,
    preserve_directory_modes: bool,
) -> Result<()> {
    let metadata = fs::symlink_metadata(src)
        .with_context(|| format!("Failed to inspect source path: {}", src.display()))?;
    if !metadata.is_dir() {
        anyhow::bail!("Source is not a regular directory: {}", src.display());
    }
    fs::create_dir_all(dest)
        .with_context(|| format!("Failed to create destination directory: {}", dest.display()))?;
    copy_regular_tree_contents(src, dest, preserve_directory_modes)
}

fn copy_regular_tree_contents(
    src: &Path,
    dest: &Path,
    preserve_directory_modes: bool,
) -> Result<()> {
    for entry in
        fs::read_dir(src).with_context(|| format!("Failed to read directory: {}", src.display()))?
    {
        let entry = entry
            .with_context(|| format!("Failed to read directory entry in {}", src.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("Failed to inspect {}", entry.path().display()))?;
        let dest_path = dest.join(entry.file_name());
        if file_type.is_dir() {
            fs::create_dir_all(&dest_path)
                .with_context(|| format!("Failed to create directory: {}", dest_path.display()))?;
            copy_regular_tree_contents(&entry.path(), &dest_path, preserve_directory_modes)?;
            if preserve_directory_modes {
                fs::set_permissions(&dest_path, entry.metadata()?.permissions())?;
            }
        } else if file_type.is_file() {
            fs::copy(entry.path(), &dest_path).with_context(|| {
                format!(
                    "Failed to copy {} to {}",
                    entry.path().display(),
                    dest_path.display()
                )
            })?;
        } else {
            anyhow::bail!(
                "Refusing to copy symlink or special file: {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn write_install_marker(version_dir: &Path, version: &str) -> Result<()> {
    let mut marker = tempfile::NamedTempFile::new_in(version_dir).with_context(|| {
        format!(
            "Failed to create install marker in {}",
            version_dir.display()
        )
    })?;
    writeln!(marker, "{version}")?;
    marker.as_file_mut().sync_all()?;
    marker
        .persist(version_dir.join(INSTALL_MARKER))
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Failed to persist install marker in {}",
                version_dir.display()
            )
        })?;
    Ok(())
}

pub(crate) const TEST_RUNTIME_MARKER: &str = ".omg-test-mock";
pub(crate) const INSTALL_PENDING_MARKER: &str = ".omg-installing";

#[derive(Debug)]
pub(crate) struct RuntimeLease {
    file: File,
}

impl RuntimeLease {
    pub(crate) fn try_lock(file: File) -> std::result::Result<Self, fs::TryLockError> {
        file.try_lock()?;
        Ok(Self { file })
    }

    fn try_lock_shared(file: File) -> std::result::Result<Self, fs::TryLockError> {
        file.try_lock_shared()?;
        Ok(Self { file })
    }
}

impl Drop for RuntimeLease {
    fn drop(&mut self) {
        // Closing alone leaves the lock held by descriptors inherited during a concurrent fork.
        if let Err(error) = self.file.unlock() {
            tracing::warn!(%error, "Failed to release runtime lease");
        }
    }
}

pub(crate) fn try_lock_runtime_install(versions_dir: &Path, version: &str) -> Result<RuntimeLease> {
    crate::core::security::validate_runtime_version(version)?;
    try_lock_runtime_file(versions_dir, &format!(".install-{version}.lock"))
}

pub(crate) fn try_lock_runtime_file(versions_dir: &Path, name: &str) -> Result<RuntimeLease> {
    lock_runtime_file(versions_dir, name, RuntimeLockMode::Mutation)
}

pub(crate) fn try_lock_runtime_file_shared(
    versions_dir: &Path,
    name: &str,
) -> Result<RuntimeLease> {
    lock_runtime_file(versions_dir, name, RuntimeLockMode::Use)
}

pub(crate) fn try_lock_runtime_use(versions_dir: &Path) -> Result<RuntimeLease> {
    lock_runtime_file(versions_dir, ".mutation.lock", RuntimeLockMode::Use)
}

#[derive(Clone, Copy)]
enum RuntimeLockMode {
    Mutation,
    Use,
}

#[cfg(unix)]
fn lock_runtime_file(
    versions_dir: &Path,
    name: &str,
    mode: RuntimeLockMode,
) -> Result<RuntimeLease> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    crate::core::paths::create_private_data_directory(versions_dir)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(versions_dir.join(name))?;
    let metadata = lock.metadata()?;
    // Verify owner-only regular file without hard-link aliasing via fstat(2)
    // (stat(2), CWE-367) before acquiring flock(2).
    anyhow::ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && is_owner_only_mode(metadata.mode()),
        "Unsafe runtime install lock"
    );
    match mode {
        RuntimeLockMode::Mutation => RuntimeLease::try_lock(lock),
        RuntimeLockMode::Use => RuntimeLease::try_lock_shared(lock),
    }.context("Another runtime mutation or active use conflicts with this operation; retry when it finishes")
}

#[cfg(not(unix))]
fn lock_runtime_file(
    versions_dir: &Path,
    name: &str,
    mode: RuntimeLockMode,
) -> Result<RuntimeLease> {
    crate::core::paths::create_private_data_directory(versions_dir)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(versions_dir.join(name))?;
    let metadata = lock.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Unsafe runtime install lock");
    match mode {
        RuntimeLockMode::Mutation => RuntimeLease::try_lock(lock),
        RuntimeLockMode::Use => RuntimeLease::try_lock_shared(lock),
    }.context("Another runtime mutation or active use conflicts with this operation; retry when it finishes")
}

#[must_use]
pub(crate) fn is_runtime_payload_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
        && [TEST_RUNTIME_MARKER, INSTALL_PENDING_MARKER].into_iter().all(|marker| {
            matches!(fs::symlink_metadata(path.join(marker)), Err(error) if error.kind() == io::ErrorKind::NotFound)
        })
}

/// Recognize published runtimes and pre-marker layouts with their expected launcher.
#[must_use]
pub(crate) fn is_valid_version_dir(version_dir: &Path) -> bool {
    if !is_runtime_payload_dir(version_dir) {
        return false;
    }
    match fs::symlink_metadata(version_dir.join(INSTALL_MARKER)) {
        Ok(metadata) => metadata.is_file(),
        Err(error) => {
            error.kind() == io::ErrorKind::NotFound && has_legacy_runtime_launcher(version_dir)
        }
    }
}

fn has_legacy_runtime_launcher(version_dir: &Path) -> bool {
    let Some(runtime) = version_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
    else {
        return false;
    };
    let launcher = match runtime {
        "bun" | "dotnet" => PathBuf::from(runtime),
        "swift" => PathBuf::from("usr/bin/swift"),
        "python" => PathBuf::from("bin/python3"),
        "erlang" => PathBuf::from("bin/erl"),
        "rust" => PathBuf::from("bin/rustc"),
        name if super::SUPPORTED_RUNTIMES.contains(&name) => Path::new("bin").join(name),
        name => {
            let Some(tool) = super::tool_registry::find_tool(name) else {
                return false;
            };
            Path::new("bin").join(tool.binary)
        }
    };
    version_dir
        .canonicalize()
        .and_then(|root| {
            root.join(launcher)
                .canonicalize()
                .map(|binary| (root, binary))
        })
        .is_ok_and(|(root, binary)| {
            binary.starts_with(&root)
                && fs::metadata(binary).is_ok_and(|metadata| {
                    #[cfg(unix)]
                    let executable = {
                        use std::os::unix::fs::PermissionsExt as _;
                        metadata.permissions().mode() & 0o111 != 0
                    };
                    #[cfg(not(unix))]
                    let executable = true;
                    metadata.is_file() && metadata.len() > 0 && executable
                })
        })
}

/// Shared version/prerelease record for runtimes whose upstream release list
/// only carries a version string and a prerelease flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseVersion {
    pub(crate) version: String,
    pub(crate) prerelease: bool,
}

/// Pick the newest non-prerelease version, so `latest` never pins an RC.
pub(crate) fn pick_latest_stable_release(versions: Vec<ReleaseVersion>) -> Option<String> {
    versions
        .into_iter()
        .find(|version| !version.prerelease)
        .map(|version| version.version)
}

/// Flatten releases into stable version numbers for partial resolution.
pub(crate) fn stable_release_names(versions: &[ReleaseVersion]) -> Vec<String> {
    versions
        .iter()
        .filter(|version| !version.prerelease)
        .map(|version| version.version.clone())
        .collect()
}

/// Ensure a staged runtime binary is executable (archives may drop mode bits).
#[cfg(unix)]
pub(crate) fn make_staged_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = fs::metadata(path)
        .with_context(|| format!("Failed to inspect staged binary: {}", path.display()))?
        .permissions();
    permissions.set_mode(permissions.mode() | 0o755);
    fs::set_permissions(path, permissions).context("Failed to mark staged binary executable")?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn make_staged_executable(_path: &Path) -> Result<()> {
    anyhow::bail!("Runtime installs are unsupported on this platform")
}

/// True when `version_dir` is a real (non-symlink) directory carrying OMG's
/// pending-install marker (and no completed install marker), left behind by an
/// interrupted post-setup step. Safe to reclaim only while holding the install
/// or mutation lease.
pub(super) fn is_recoverable_pending_install_dir(version_dir: &Path) -> bool {
    fs::symlink_metadata(version_dir).is_ok_and(|metadata| metadata.is_dir())
        && fs::symlink_metadata(version_dir.join(INSTALL_PENDING_MARKER))
            .is_ok_and(|metadata| metadata.is_file())
        && matches!(
            fs::symlink_metadata(version_dir.join(INSTALL_MARKER)),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        )
}

pub(super) fn blocked_install_destination(version_dir: &Path) -> String {
    format!(
        "Runtime path {} was left untouched. Inspect it and, if you own it, move it aside before retrying the install",
        version_dir.display()
    )
}

pub(super) fn require_unoccupied_install_destination(version_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(version_dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| blocked_install_destination(version_dir)),
        Ok(_) if is_recoverable_pending_install_dir(version_dir) => {
            fs::remove_dir_all(version_dir)
                .context("Failed to clean up interrupted runtime installation")?;
            Ok(())
        }
        Ok(_) => anyhow::bail!("{}", blocked_install_destination(version_dir)),
    }
}

#[cfg(all(test, unix))]
pub(crate) fn detach_test_session() {
    // Under `cargo nextest`, each test binary already runs as its own process
    // group/session leader so `setsid(2)` returns `EPERM` (its only POSIX error).
    let _ = nix::unistd::setsid();
}

#[cfg(test)]
pub(crate) fn mark_test_runtime_complete(version_dir: &Path) -> Result<()> {
    let version = version_dir
        .file_name()
        .and_then(|name| name.to_str())
        .context("Missing test runtime version")?;
    fs::write(version_dir.join(INSTALL_MARKER), format!("{version}\n"))?;
    Ok(())
}

/// Return whether a runtime binary directory is safe to prepend to `PATH`.
///
/// It must be a real directory owned by the current user (or root) and not
/// writable by group/other users. This prevents a repository pin from making
/// an attacker-writable runtime tree shadow ordinary commands.
#[must_use]
fn is_trusted_runtime_dir_chain(path: &Path, boundary: &Path) -> bool {
    if !path.starts_with(boundary) {
        return false;
    }
    for directory in path.ancestors() {
        let Ok(metadata) = fs::symlink_metadata(directory) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let current_uid = nix::unistd::geteuid().as_raw();
            if metadata.file_type().is_symlink() {
                // Allow root-owned OS compatibility symlinks on strict ancestors
                // (e.g. macOS `/var -> private/var`, `/tmp -> private/tmp`) only
                // when their canonical target chain up to `/` is also trusted.
                if directory != path
                    && metadata.uid() == 0
                    && let Ok(resolved) = fs::canonicalize(directory)
                    && resolved != directory
                    && is_trusted_runtime_dir_chain(&resolved, Path::new("/"))
                {
                    if directory == boundary {
                        return true;
                    }
                    continue;
                }
                return false;
            }
            if !metadata.file_type().is_dir() {
                return false;
            }
            let mode = metadata.mode();
            // POSIX sticky bit (`S_ISVTX`, `0o1000`) on a root-owned strict
            // ancestor (e.g. `/tmp`, `/var/tmp`) prevents non-owners from
            // renaming or unlinking owned subdirectories. Non-sticky
            // world/group-writable ancestors and writable leaf `bin` dirs
            // remain rejected (CWE-426 / CWE-732).
            let root_sticky_ancestor =
                directory != path && metadata.uid() == 0 && mode & 0o1000 != 0;
            if (metadata.uid() != 0 && metadata.uid() != current_uid)
                || (mode & 0o022 != 0 && !root_sticky_ancestor)
            {
                return false;
            }
        }
        #[cfg(not(unix))]
        if !metadata.file_type().is_dir() {
            return false;
        }
        if directory == boundary {
            return true;
        }
    }
    false
}

#[must_use]
pub(crate) fn is_trusted_runtime_bin_dir(path: &Path) -> bool {
    let data_dir = crate::core::paths::data_dir();
    if path.starts_with(&data_dir) {
        return is_trusted_runtime_dir_chain(path, &data_dir);
    }
    if let Some(home) = home::home_dir()
        && path.starts_with(&home)
    {
        return is_trusted_runtime_dir_chain(path, &home);
    }
    // Validate the full ancestor chain up to `/` on Unix so a world-writable
    // parent outside `data_dir` and `$HOME` cannot host a trusted `bin` dir
    // (CWE-426 / CWE-732).
    #[cfg(unix)]
    {
        path.is_absolute() && is_trusted_runtime_dir_chain(path, Path::new("/"))
    }
    #[cfg(not(unix))]
    {
        is_trusted_runtime_dir_chain(path, path)
    }
}

/// Require a regular file at `path`. Symlinks, directories, and missing paths fail closed.
pub(crate) fn require_regular_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => anyhow::bail!(
            "Expected a regular file at {}, found a symlink or special path",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("Missing required runtime binary: {}", path.display())
        }
        Err(error) => Err(error)
            .with_context(|| format!("Failed to inspect runtime binary: {}", path.display())),
    }
}

/// Activate a runtime version only after its expected binary is a regular file.
#[cfg(test)]
fn activate_version(versions_dir: &Path, version: &str, expected_binary: &Path) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    activate_version_with_lease(versions_dir, version, expected_binary, &mutation_lease)
}

/// Activate a version whose launcher is a regular file under the mutation lease.
pub(crate) fn activate_version_with_lease(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
    mutation_lease: &RuntimeLease,
) -> Result<()> {
    require_regular_file(&versions_dir.join(version).join(expected_binary))?;
    set_current_version_with_lease(versions_dir, version, mutation_lease)
}

/// Activate a runtime whose vendor launcher may be an internal symlink.
///
/// The resolved launcher must remain inside the real version directory and end
/// at a regular file. Absolute or relative links that escape the version tree
/// fail closed.
#[cfg(test)]
fn activate_version_with_linked_binary(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    activate_version_with_linked_binary_with_lease(
        versions_dir,
        version,
        expected_binary,
        &mutation_lease,
    )
}

/// Activate a version whose launcher can be an internal symlink under the mutation lease.
pub(crate) fn activate_version_with_linked_binary_with_lease(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
    mutation_lease: &RuntimeLease,
) -> Result<()> {
    require_internal_runtime_binary(&versions_dir.join(version), expected_binary)?;
    set_current_version_with_lease(versions_dir, version, mutation_lease)
}

pub(crate) fn require_internal_runtime_binary(
    version_dir: &Path,
    expected_binary: &Path,
) -> Result<()> {
    let candidate = version_dir.join(expected_binary);
    let metadata = fs::symlink_metadata(&candidate)
        .with_context(|| format!("Failed to inspect runtime binary: {}", candidate.display()))?;
    if !metadata.is_file() && !metadata.file_type().is_symlink() {
        anyhow::bail!(
            "Expected a regular file or internal symlink at {}, found a special path",
            candidate.display()
        );
    }

    let canonical_version = fs::canonicalize(version_dir).with_context(|| {
        format!(
            "Failed to resolve runtime version directory: {}",
            version_dir.display()
        )
    })?;
    let canonical_binary = fs::canonicalize(&candidate)
        .with_context(|| format!("Failed to resolve runtime binary: {}", candidate.display()))?;
    if !canonical_binary.starts_with(&canonical_version) {
        anyhow::bail!(
            "Runtime binary symlink escapes version directory: {}",
            candidate.display()
        );
    }
    require_regular_file(&canonical_binary)
}

/// Remove an installed runtime version directory.
///
/// Refuses when the version is active (switch first), when the version is
/// not installed, and when the version path is not a real directory:
/// following a symlink here could delete outside the versions tree.
/// Mirrors the validation `set_current_version` applies on the way in.
pub(crate) fn uninstall_version(versions_dir: &Path, version: &str) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    uninstall_version_with_lease(versions_dir, version, &mutation_lease)
}

/// [`uninstall_version`] for a caller that already holds the mutation lease.
pub(crate) fn uninstall_version_with_lease(
    versions_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;

    // is_valid_version_dir rejects symlinks, so the removal below cannot
    // escape the versions tree through a linked version path.
    let version_dir = versions_dir.join(version);
    if !is_valid_version_dir(&version_dir) && !is_recoverable_pending_install_dir(&version_dir) {
        if fs::symlink_metadata(&version_dir).is_ok() {
            anyhow::bail!(
                "Version {version} is not installed; nothing to remove. {}",
                blocked_install_destination(&version_dir)
            );
        }
        anyhow::bail!("Version {version} is not installed; nothing to remove");
    }
    let current = versions_dir.join("current");
    if fs::read_link(&current).is_ok_and(|target| target.ends_with(version))
        || fs::canonicalize(&current).is_ok_and(|active| {
            fs::canonicalize(&version_dir).is_ok_and(|installed| installed == active)
        })
    {
        anyhow::bail!("Version {version} is active; switch to another version before removing it");
    }
    ensure_removable_version_dir(&version_dir)?;
    fs::remove_dir_all(&version_dir).with_context(|| {
        format!(
            "Failed to remove runtime version directory: {}",
            version_dir.display()
        )
    })?;
    // Clean up `.security/{key}.{identity,admission}.json` only after removal
    // succeeds; never unlink `*.lock` files per flock(2) inode semantics.
    super::security::cleanup_version_state(&version_dir)?;
    Ok(())
}

/// Create or update the "current" symlink
#[cfg(test)]
pub(crate) fn set_current_version(versions_dir: &Path, version: &str) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    set_current_version_with_lease(versions_dir, version, &mutation_lease)
}

/// Create or update the current symlink while holding the mutation lease.
pub(crate) fn set_current_version_with_lease(
    versions_dir: &Path,
    version: &str,
    _mutation_lease: &RuntimeLease,
) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;

    let current_link = versions_dir.join("current");
    let version_dir = versions_dir.join(version);

    if !is_valid_version_dir(&version_dir) {
        anyhow::bail!(
            "Version {version} is not installed as a valid directory. Install it first with: omg use <runtime>@{version}"
        );
    }

    super::security::require_prepared(&version_dir, &version_dir)?;

    #[cfg(not(unix))]
    anyhow::bail!("Runtime version switching is unsupported on this platform");

    #[cfg(unix)]
    {
        match fs::symlink_metadata(&current_link) {
            Ok(metadata) if !metadata.file_type().is_symlink() => {
                anyhow::bail!(
                    "Refusing to replace non-symlink current runtime path: {}",
                    current_link.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect current runtime path: {}",
                        current_link.display()
                    )
                });
            }
        }

        let temp_link = tempfile::Builder::new()
            .prefix(".current-")
            .tempfile_in(versions_dir)
            .with_context(|| {
                format!(
                    "Failed to create temporary runtime link in {}",
                    versions_dir.display()
                )
            })?
            .into_temp_path();
        fs::remove_file(&temp_link).with_context(|| {
            format!(
                "Failed to prepare temporary runtime link: {}",
                temp_link.display()
            )
        })?;
        let target = std::path::absolute(&version_dir)?;
        std::os::unix::fs::symlink(target, &temp_link).with_context(|| {
            format!(
                "Failed to create temporary runtime link: {}",
                temp_link.display()
            )
        })?;
        fs::rename(&temp_link, &current_link).with_context(|| {
            format!(
                "Failed to activate runtime version {version} at {}",
                current_link.display()
            )
        })?;
        // Persist the atomic symlink replacement in `versions_dir` (renameat2(2)).
        crate::core::safe_ops::sync_parent_directory_sync(&current_link)?;

        Ok(())
    }
}

fn visible_version_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    (!name.starts_with('.') && name != "current").then_some(name)
}

/// Get the current version from the "current" symlink
pub(crate) fn get_current_version(versions_dir: &Path) -> Option<String> {
    let current_link = versions_dir.join("current");
    let target = fs::read_link(current_link).ok()?;
    let version = visible_version_name(&target)?;
    let expected = versions_dir.join(version);
    if !is_valid_version_dir(&expected) {
        return None;
    }

    let target = fs::canonicalize(versions_dir.join(&target)).ok()?;
    let expected = fs::canonicalize(expected).ok()?;
    (target == expected).then(|| version.to_owned())
}

/// List installed versions in a directory
pub(crate) fn list_installed_versions(versions_dir: &Path) -> Result<Vec<String>> {
    // Query once and preserve access errors: Path::exists() would turn an
    // unreadable parent into a false, successful empty installation inventory.
    let entries = match fs::read_dir(versions_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };

    let mut versions = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if let Some(name) = visible_version_name(&path)
            && is_valid_version_dir(&path)
        {
            versions.push(name.to_owned());
        }
    }

    versions.sort_by_cached_key(|version| {
        (
            std::cmp::Reverse(VersionSortKey::parse(version)),
            std::cmp::Reverse(version.clone()),
        )
    });
    Ok(versions)
}

fn version_numeric_parts(version: &str) -> Vec<&str> {
    version
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect()
}

fn compare_numeric_parts(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    let left = if left.is_empty() { "0" } else { left };
    let right = if right.is_empty() { "0" } else { right };
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

/// Compare two numeric component lists position by position, padding the
/// shorter list with zeroes. Components stay as digit strings, so absurdly
/// long vendor components never overflow an integer.
fn compare_part_lists<S: AsRef<str>>(left: &[S], right: &[S]) -> Ordering {
    let max_len = left.len().max(right.len());
    (0..max_len)
        .map(|index| {
            compare_numeric_parts(
                left.get(index).map_or("0", AsRef::as_ref),
                right.get(index).map_or("0", AsRef::as_ref),
            )
        })
        .find(|&ordering| ordering != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// Split a version at its first character that is neither a digit nor a dot,
/// yielding the numeric core and the trailing pre-release/build suffix.
///
/// `3.12.0` -> (`3.12.0`, `""`), `3.12.0rc1` -> (`3.12.0`, `rc1`),
/// `3.12.0-1ubuntu1` -> (`3.12.0`, `-1ubuntu1`).
fn core_and_suffix(version: &str) -> (&str, &str) {
    match version.find(|character: char| !character.is_ascii_digit() && character != '.') {
        Some(index) => version.split_at(index),
        None => (version, ""),
    }
}

// Each operand gets its own key: parsing must not depend on its partner.
// Valid SemVer keeps dot-delimited identifiers (alpha10 is lexical).
// Vendor grammar: numeric dot core, optional '-' then a recognized ASCII
// stage, followed by digits or dot-separated numeric identifiers. Compact
// rc10 becomes [rc, 10]; stage is compared before its natural sequence.
// These keys deliberately do not equate SemVer rc10 with vendor rc10.
// Other suffixes retain numeric packaging-revision ordering, not stage rules.
fn parse_version_key(version: &str) -> (Vec<&str>, Option<Vec<&str>>, Vec<&str>) {
    let version = version.trim_start_matches(['v', 'V']);
    let version = version.split_once('+').map_or(version, |(core, _)| core);
    let (core, suffix) = core_and_suffix(version);
    let suffix = suffix.strip_prefix('-').unwrap_or(suffix);
    let prerelease = if semver::Version::parse(version).is_ok() {
        (!suffix.is_empty()).then(|| suffix.split('.').collect())
    } else {
        let stage_end = suffix
            .find(|character: char| !character.is_ascii_alphabetic())
            .unwrap_or(suffix.len());
        let (stage, sequence) = suffix.split_at(stage_end);
        let stage_only = sequence.is_empty();
        let sequence = sequence.strip_prefix('.').unwrap_or(sequence);
        let recognized = [
            "alpha", "beta", "rc", "pre", "dev", "nightly", "snapshot", "a", "b",
        ]
        .contains(&stage);
        if recognized
            && (stage_only
                || sequence
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())))
        {
            let mut identifiers = vec![stage];
            if !sequence.is_empty() {
                identifiers.extend(sequence.split('.'));
            }
            Some(identifiers)
        } else {
            None
        }
    };
    (
        version_numeric_parts(core),
        prerelease,
        version_numeric_parts(suffix),
    )
}

fn compare_identifiers<S: AsRef<str>>(left: &[S], right: &[S]) -> Ordering {
    for (left, right) in left.iter().zip(right) {
        let left = left.as_ref();
        let right = right.as_ref();
        let left_numeric = left.bytes().all(|byte| byte.is_ascii_digit());
        let right_numeric = right.bytes().all(|byte| byte.is_ascii_digit());
        let ordering = match (left_numeric, right_numeric) {
            (true, true) => compare_numeric_parts(left, right),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => left.cmp(right),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    left.len().cmp(&right.len())
}

fn compare_version_keys<S: AsRef<str>>(
    a_core: &[S],
    a_pre: Option<&[S]>,
    a_revision: &[S],
    b_core: &[S],
    b_pre: Option<&[S]>,
    b_revision: &[S],
) -> Ordering {
    compare_part_lists(a_core, b_core).then_with(|| match (a_pre, b_pre) {
        (Some(a), Some(b)) => compare_identifiers(a, b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => compare_part_lists(a_revision, b_revision),
    })
}

#[derive(Debug)]
struct VersionSortKey {
    core: Vec<String>,
    prerelease: Option<Vec<String>>,
    revision: Vec<String>,
}

impl VersionSortKey {
    fn parse(version: &str) -> Self {
        let (core, prerelease, revision) = parse_version_key(version);
        Self {
            core: core.into_iter().map(str::to_owned).collect(),
            prerelease: prerelease.map(|parts| parts.into_iter().map(str::to_owned).collect()),
            revision: revision.into_iter().map(str::to_owned).collect(),
        }
    }
}

impl Ord for VersionSortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_version_keys(
            &self.core,
            self.prerelease.as_deref(),
            &self.revision,
            &other.core,
            other.prerelease.as_deref(),
            &other.revision,
        )
    }
}

impl PartialOrd for VersionSortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for VersionSortKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for VersionSortKey {}

/// Compare version strings in ascending order.
///
/// Semantic versions use SemVer precedence, including pre-release ordering.
/// Vendor formats use unbounded numeric cores and recognized stage/sequence
/// tokens. Leading v/V and build metadata do not affect precedence. Unknown
/// vendor suffixes retain natural numeric packaging-revision ordering.
#[must_use]
pub(crate) fn version_cmp(a: &str, b: &str) -> Ordering {
    let (a_core, a_pre, a_revision) = parse_version_key(a);
    let (b_core, b_pre, b_revision) = parse_version_key(b);
    compare_version_keys(
        &a_core,
        a_pre.as_deref(),
        &a_revision,
        &b_core,
        b_pre.as_deref(),
        &b_revision,
    )
}

#[must_use]
fn strip_v_prefix(version: &str) -> &str {
    let bytes = version.as_bytes();
    if matches!(bytes.first(), Some(b'v' | b'V')) && bytes.get(1).is_some_and(u8::is_ascii_digit) {
        &version[1..]
    } else {
        version
    }
}

/// Normalize a version string by stripping a single leading 'v' prefix.
#[must_use]
pub(crate) fn normalize_version(version: &str) -> String {
    strip_v_prefix(version).to_owned()
}

/// Return whether a requested version is a partial semver request — one or
/// two all-numeric dot-separated components such as `20` or `3.12`.
///
/// Only partial requests need vendor-list resolution; exact versions and
/// aliases (`latest`, `lts/iron`, `1.22rc1`) pass through untouched.
#[must_use]
pub(crate) fn is_partial_version(requested: &str) -> bool {
    let requested = strip_v_prefix(requested);
    let mut count = 0usize;
    for part in requested.split('.') {
        count += 1;
        if count > 2 || part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    count > 0
}

/// Resolve a partial version request against a vendor's available list.
///
/// A request is resolvable when it is one to three dot-separated numeric
/// components. A partial request (`20`, `3.12`) resolves to the newest
/// available version extending it at a component boundary (`3.12` matches
/// `3.12.7` but never `3.120.0`). A fully-specified request passes through
/// only when present in `available`. Anything else — including garbage —
/// returns `None`, and callers fall back to the requested string so the
/// existing not-found UX applies unchanged.
#[must_use]
pub(crate) fn resolve_partial_version(available: &[String], requested: &str) -> Option<String> {
    let requested = strip_v_prefix(requested);
    let mut part_count = 0usize;
    for part in requested.split('.') {
        part_count += 1;
        if part_count > 3 || part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
    }
    let extends_request = |candidate: &str| -> bool {
        let candidate = strip_v_prefix(candidate);
        candidate == requested
            || (part_count < 3
                && candidate
                    .strip_prefix(requested)
                    .is_some_and(|suffix| suffix.starts_with('.')))
    };
    available
        .iter()
        .filter(|candidate| extends_request(candidate))
        // `max_by` yields the LAST maximum, so a bare version comparison lets
        // the vendor's list order pick the winner among equal candidates.
        // Tie-break on the raw string to make the choice deterministic; a
        // final release already outranks a pre-release via `version_cmp`.
        .max_by(|a, b| version_cmp(a, b).then_with(|| a.cmp(b)))
        .map(|newest| normalize_version(newest))
}

/// Sort version records newest-first with a deterministic tie-breaker.
pub(crate) fn sort_versions_desc_by<T>(items: &mut [T], mut version: impl FnMut(&T) -> &str) {
    items.sort_by_cached_key(|item| {
        let version = version(item);
        (
            std::cmp::Reverse(VersionSortKey::parse(version)),
            version.to_owned(),
        )
    });
}

/// Extract and validate the unique SHA-256 digest for `filename` from a
/// `sha256sum`-style manifest (`<hex>  <filename>`).
pub(crate) fn checksum_for_filename(text: &str, filename: &str, source: &str) -> Result<String> {
    let mut matches = text.lines().filter_map(|line| {
        let mut parts = line.split_whitespace();
        let digest = parts.next()?;
        let name = parts.next()?;
        (name == filename && parts.next().is_none()).then_some(digest)
    });
    let digest = matches
        .next()
        .ok_or_else(|| anyhow::anyhow!("Checksum not found for {filename}"))?;
    anyhow::ensure!(
        matches.next().is_none(),
        "Duplicate checksum entries found for {filename}"
    );
    parse_sha256_digest(digest, source)
}

fn parse_hex_digest(
    value: &str,
    prefix: &str,
    expected_len: usize,
    algorithm: &str,
    source: &str,
) -> Result<String> {
    let digest = value
        .split_whitespace()
        .next()
        .and_then(|digest| digest.strip_prefix(prefix).or(Some(digest)))
        .filter(|digest| {
            digest.len() == expected_len && digest.chars().all(|c| c.is_ascii_hexdigit())
        })
        .ok_or_else(|| anyhow::anyhow!("Invalid {algorithm} digest returned by {source}"))?;
    Ok(digest.to_ascii_lowercase())
}

/// Parse and validate a SHA-256 digest returned by a runtime vendor.
///
/// Vendors may serve the digest alone or as `"<hex>  <filename>"`; only the
/// digest is returned. Rejects anything that is not exactly 64 hex characters.
pub(crate) fn parse_sha256_digest(value: &str, source: &str) -> Result<String> {
    parse_hex_digest(value, "sha256:", 64, "SHA-256", source)
}

/// Validate a vendor-supplied SHA-512 checksum (128 lowercase hex digits),
/// accepting an optional `sha512:` prefix and manifest-style trailing text.
pub(crate) fn parse_sha512_digest(value: &str, source: &str) -> Result<String> {
    parse_hex_digest(value, "sha512:", 128, "SHA-512", source)
}

/// Extract only the parsed host for diagnostics, never URL credentials or tokens.
fn extract_domain(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown-host".to_owned())
}

/// Print installation success message
pub(crate) fn print_installed(runtime: &str, version: &str) {
    println!(
        "\n{} {} {} installed successfully!",
        style::positive("✓"),
        style::runtime(runtime),
        style::caution(version)
    );
}

/// Print version switch message
pub(crate) fn print_using(runtime: &str, version: &str, bin_path: &Path) {
    println!(
        "{} Now using {} {}",
        style::positive("✓"),
        style::runtime(runtime),
        style::caution(version)
    );
    println!("  {} {}", style::dim("PATH:"), bin_path.display());
}

/// Print already installed message
pub(crate) fn print_already_installed(runtime: &str, version: &str) {
    println!(
        "{} {} {} is already installed",
        style::positive("✓"),
        style::runtime(runtime),
        style::caution(version)
    );
}

/// Implement the shared runtime-manager methods for a manager with a
/// `versions_dir` field.
macro_rules! impl_runtime_common {
    ($manager_type:ty) => {
        impl $manager_type {
            /// List all installed versions of this runtime
            pub fn list_installed(&self) -> Result<Vec<String>> {
                $crate::runtimes::common::list_installed_versions(&self.versions_dir)
            }

            /// Get the currently active version
            #[cfg(test)]
            #[must_use]
            pub fn current_version(&self) -> Option<String> {
                $crate::runtimes::common::get_current_version(&self.versions_dir)
            }
        }
    };
}
pub(crate) use impl_runtime_common;

/// Run newly downloaded runtime code without exposing the caller's credentials,
/// agents, language hooks, or package-manager configuration.
pub(crate) fn harden_untrusted_runtime_command(
    command: &mut std::process::Command,
    isolated_home: &Path,
) {
    command
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", isolated_home)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
}

#[cfg(test)]
pub(crate) fn assert_constructor_inventory<F>(
    runtime: &str,
    test_name: &str,
    query: F,
) -> Result<()>
where
    F: FnOnce() -> Result<(Vec<String>, Option<String>)>,
{
    const CHILD: &str = "OMG_RUNTIME_CONSTRUCTOR_CHILD";
    let marker = format!("[omg-runtime-constructor-child] runtime={runtime} test={test_name}");
    if std::env::var(CHILD).as_deref() == Ok(test_name) {
        let (installed, current) = query()?;
        anyhow::ensure!(
            installed == ["2.0.0", "1.0.0"],
            "{runtime} constructor returned the wrong installed inventory: {installed:?}"
        );
        anyhow::ensure!(
            current.as_deref() == Some("1.0.0"),
            "{runtime} constructor returned the wrong current version: {current:?}"
        );
        println!("{marker}");
        return Ok(());
    }

    let data = tempfile::Builder::new()
        .prefix("omg-runtime-constructor-")
        .tempdir_in("/var/tmp")?;
    for (versions, versions_to_create, current) in [
        (
            data.path().join("versions").join(runtime),
            ["1.0.0", "2.0.0"],
            "1.0.0",
        ),
        (
            data.path().join("wrong-ancestor").join(runtime),
            ["8.0.0", "9.0.0"],
            "9.0.0",
        ),
        (data.path().join(runtime), ["6.0.0", "7.0.0"], "7.0.0"),
    ] {
        for version in versions_to_create {
            fs::create_dir_all(versions.join(version))?;
            mark_test_runtime_complete(&versions.join(version))?;
        }
        std::os::unix::fs::symlink(current, versions.join("current"))?;
    }

    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, test_name)
        .env("OMG_DATA_DIR", data.path())
        .env("OMG_NATIVE_TEST_DATA_DIR", "1")
        .env("OMG_TEST_MODE", "0")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        output.status.success()
            && stdout.matches("running 1 test").count() == 1
            && stdout.matches("1 passed; 0 failed; 0 ignored;").count() == 1
            && stdout.matches(&format!("test {test_name} ...")).count() == 1
            && stdout.matches(&marker).count() == 1,
        "{runtime} constructor fixture failed for {test_name}:\n{stdout}\n{stderr}"
    );
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    fn prepare_runtime_fixture(
        tree: &std::path::Path,
        destination: &std::path::Path,
        version: &str,
    ) -> anyhow::Result<()> {
        crate::runtimes::security::fixture_prepare("node", version, tree, destination)?;
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_reports_stalled_body_without_exposing_urls() -> anyhow::Result<()> {
        if crate::core::testing::run_isolated_test(
            "runtimes::common::tests::runtime_download_reports_stalled_body_without_exposing_urls",
        ) {
            return Ok(());
        }
        for url in [
            "https://example.com/private-path?token=private-token",
            "https://example.com?token=private-token",
            "https://example.com#private-fragment",
            "https://private-user:private-password@example.com/archive",
            "invalid-private-url",
        ] {
            assert_runtime_download_logs_are_redacted(url).await?;
        }
        Ok(())
    }

    async fn assert_runtime_download_logs_are_redacted(host_url: &str) -> anyhow::Result<()> {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::instrument::WithSubscriber;

        #[derive(Clone)]
        struct Capture {
            bytes: Arc<Mutex<Vec<u8>>>,
            body_started: Arc<tokio::sync::Notify>,
            progress: Arc<tokio::sync::Notify>,
        }
        impl Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let mut captured = self.bytes.lock().unwrap();
                captured.extend_from_slice(bytes);
                let text = String::from_utf8_lossy(&captured);
                if text.contains("Runtime download body started") {
                    self.body_started.notify_one();
                }
                if text.contains("Runtime download body progress") {
                    self.progress.notify_one();
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Capture {
            bytes: Arc::new(Mutex::new(Vec::new())),
            body_started: Arc::new(tokio::sync::Notify::new()),
            progress: Arc::new(tokio::sync::Notify::new()),
        };
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("private-filename.tar.gz");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!(
            "http://{}/private-path?token=private-token",
            listener.local_addr()?
        );
        let client = reqwest::Client::builder().no_proxy().build()?;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = async {
            let (mut socket, _) = listener.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(socket.read_u8().await?);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\na")
                .await?;
            released.await?;
            socket.write_all(b"bcd").await?;
            Ok::<_, anyhow::Error>(())
        };
        let host = extract_domain(host_url);
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            &host,
            |_| async { Ok(client.get(&url).send().await?) },
            &dest,
        )
        .with_subscriber(subscriber);
        let observe = async {
            // Keep real socket setup independent of virtual-clock scheduling.
            captured.body_started.notified().await;
            let partial = fs::read_dir(directory.path())?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .find(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(".download-"))
                })
                .expect("owned partial download exists before body progress");
            let mut partial_bytes = 0;
            while partial_bytes == 0 {
                tokio::task::yield_now().await;
                partial_bytes = fs::metadata(&partial)?.len();
            }
            assert_eq!(partial_bytes, 1);
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(31)).await;
            captured.progress.notified().await;
            let logs = String::from_utf8(captured.bytes.lock().unwrap().clone()).unwrap();
            assert!(logs.contains("Runtime download body progress"), "{logs}");
            assert!(!logs.contains("Runtime download body complete"));
            let progress = logs
                .lines()
                .find(|line| line.contains("Runtime download body progress"))
                .expect("complete heartbeat event");
            let fields: Vec<_> = progress
                .split_whitespace()
                .filter_map(|token| token.split_once('='))
                .collect();
            for name in [
                "attempt",
                "host",
                "bytes_received",
                "downloaded",
                "elapsed_ms",
            ] {
                assert_eq!(
                    fields.iter().filter(|(key, _)| *key == name).count(),
                    1,
                    "{progress}"
                );
            }
            let value = |name: &str| fields.iter().find(|(key, _)| *key == name).unwrap().1;
            let number = |name: &str| {
                value(name)
                    .parse::<u128>()
                    .expect("numeric heartbeat field")
            };
            assert_eq!(number("attempt"), 1, "{progress}");
            let expected_host = if host_url == "invalid-private-url" {
                "unknown-host"
            } else {
                "example.com"
            };
            assert_eq!(value("host").trim_matches('"'), expected_host, "{progress}");
            assert_eq!(number("bytes_received"), number("downloaded"), "{progress}");
            assert!(number("bytes_received") <= 1, "{progress}");
            assert_eq!(number("bytes_received"), 1, "{progress}");
            assert!(number("elapsed_ms") >= 30_000, "{progress}");
            tokio::time::resume();
            release.send(()).unwrap();
            Ok::<_, anyhow::Error>(())
        };
        let ((), (temporary, digest), ()) =
            tokio::time::timeout(std::time::Duration::from_secs(90), async {
                tokio::try_join!(server, download, observe)
            })
            .await
            .expect("download phase evidence must arrive")?;
        assert_eq!(fs::read(&temporary)?, b"abcd");
        assert_eq!(digest, hex::encode(Sha256::digest(b"abcd")));
        let logs = String::from_utf8(captured.bytes.lock().unwrap().clone())?;
        assert!(
            logs.contains("request started") && logs.contains("body complete"),
            "{logs}"
        );
        assert!(logs.contains("downloaded=4"));
        for secret in [
            "private-path",
            "private-token",
            "private-filename",
            "private-fragment",
            "private-user",
            "private-password",
            "invalid-private-url",
        ] {
            assert!(!logs.contains(secret));
        }
        assert!(!dest.exists());
        drop(temporary);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_recovers_from_low_speed_stall_with_validated_resume()
    -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let payload: Vec<u8> = (0..256_u32).map(|i| (i & 0xff) as u8).collect();
        let prefix_len = 16;
        let etag = "\"stall-fixture-v1\"";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let client = reqwest::Client::builder().no_proxy().build()?;
        let server_payload = payload.clone();
        let server = tokio::spawn(async move {
            // Attempt 1: send only 16 bytes (< 64-byte floor) and then stall.
            let (mut first, _) = listener.accept().await?;
            let mut req1 = Vec::new();
            while !req1.ends_with(b"\r\n\r\n") {
                req1.push(first.read_u8().await?);
            }
            let head1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                server_payload.len()
            );
            first.write_all(head1.as_bytes()).await?;
            first.write_all(&server_payload[..prefix_len]).await?;
            // Wait for the client to abort the stalled stream.
            let mut drain = [0u8; 16];
            let _ = first.read(&mut drain).await;
            drop(first);

            // Attempt 2: expect validated Range resume from offset 16 and deliver the rest fast.
            let (mut second, _) = listener.accept().await?;
            let mut req2 = Vec::new();
            while !req2.ends_with(b"\r\n\r\n") {
                req2.push(second.read_u8().await?);
            }
            let req2_text = String::from_utf8(req2)?.to_ascii_lowercase();
            assert!(
                req2_text.contains(&format!("range: bytes={prefix_len}-")),
                "stalled attempt must resume with Range header: {req2_text}"
            );
            assert!(
                req2_text.contains(&format!("if-range: {etag}")),
                "stalled attempt must bind resume to strong ETag: {req2_text}"
            );
            let remaining = &server_payload[prefix_len..];
            let head2 = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                remaining.len(),
                prefix_len,
                server_payload.len() - 1,
                server_payload.len()
            );
            second.write_all(head2.as_bytes()).await?;
            second.write_all(remaining).await?;
            second.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("go.tar.gz");
        let (temporary, digest) = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
            "go.dev",
            |resume| {
                let client = client.clone();
                let url = url.clone();
                async move {
                    let mut req = client.get(&url);
                    if let Some(range) = resume {
                        req = req
                            .header(reqwest::header::RANGE, format!("bytes={}-", range.offset))
                            .header(reqwest::header::IF_RANGE, range.validator);
                    }
                    Ok(req.send().await?)
                }
            },
            &dest,
            std::time::Duration::from_millis(80),
            64,
            DOWNLOAD_OVERALL_TIMEOUT,
        )
        .await?;
        server.await??;
        let root = File::open(directory.path())?;
        let name = temporary.file_name().context("Download lacks a filename")?;
        let handle = rustix::fs::openat(
            &root,
            name,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .expect("open downloaded runtime temp file");
        let mut written = Vec::new();
        File::from(handle).read_to_end(&mut written)?;
        assert_eq!(written, payload);
        assert_eq!(digest, hex::encode(Sha256::digest(&payload)));
        Ok(())
    }

    async fn runtime_status_download_fixture(
        statuses: &[u16],
        dest: &Path,
        requests: &std::sync::atomic::AtomicUsize,
    ) -> anyhow::Result<(tempfile::TempPath, String)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(2))
            .build()?;
        let server = async {
            for status in statuses {
                let (mut stream, _) = listener.accept().await?;
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(header.len() < 4096, "fixture request header too large");
                    header.push(stream.read_u8().await?);
                }
                anyhow::ensure!(header.starts_with(b"GET /archive HTTP/1.1\r\n"));
                requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body: &[u8] = if *status == 200 {
                    b"verified runtime archive fixture"
                } else {
                    b"upstream error body must not enter the archive"
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(body).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |resume| {
                assert!(resume.is_none());
                let client = &client;
                let url = &url;
                async move { Ok(client.get(url).send().await?) }
            },
            dest,
        );
        let ((), result) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::try_join!(server, download)
        })
        .await??;
        Ok(result)
    }

    #[tokio::test]
    async fn runtime_download_recovers_from_transient_status_without_error_body()
    -> anyhow::Result<()> {
        use rustix::fs::{Mode, OFlags, openat};

        for status in [408, 429, 500, 502, 503, 504] {
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            let requests = std::sync::atomic::AtomicUsize::new(0);
            let result = runtime_status_download_fixture(&[status, 200], &dest, &requests).await;
            assert!(result.is_ok(), "HTTP {status} must recover: {result:?}");
            let (temporary, actual) = result?;
            let expected = b"verified runtime archive fixture";
            assert_eq!(actual, hex::encode(Sha256::digest(expected)));
            assert_eq!(temporary.parent(), Some(directory.path()));
            let root = File::open(directory.path())?;
            let name = temporary.file_name().context("Download lacks a filename")?;
            let handle = openat(
                &root,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW,
                Mode::empty(),
            )?;
            let mut written = Vec::new();
            File::from(handle).read_to_end(&mut written)?;
            assert_eq!(written, expected);
            assert!(
                !dest.exists(),
                "unverified downloads must remain unpublished"
            );
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
            drop(temporary);
            assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_status_budget_preserves_refusals_and_destination()
    -> anyhow::Result<()> {
        for (statuses, expected_requests, diagnostic) in [
            (vec![502, 502, 502, 200], 3, "HTTP 502"),
            (vec![403, 200], 1, "HTTP 403"),
            (vec![404, 200], 1, "Version not found (404)"),
            (vec![416, 200], 1, "HTTP 416"),
        ] {
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            fs::write(&dest, b"existing verified archive")?;
            let requests = std::sync::atomic::AtomicUsize::new(0);
            let error = runtime_status_download_fixture(&statuses, &dest, &requests)
                .await
                .expect_err("persistent errors and permanent refusals must remain failures");
            assert!(format!("{error:#}").contains(diagnostic), "{error:#}");
            assert_eq!(
                requests.load(std::sync::atomic::Ordering::SeqCst),
                expected_requests
            );
            assert_eq!(fs::read(&dest)?, b"existing verified archive");
            assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_status_retry_retains_range_and_shares_body_budget()
    -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for recover in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let body = b"runtime archive with a retained prefix";
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            let requests = std::sync::atomic::AtomicUsize::new(0);
            let client = reqwest::Client::builder()
                .no_proxy()
                .read_timeout(std::time::Duration::from_secs(1))
                .build()?;
            let server = async {
                async fn read_request(
                    stream: &mut tokio::net::TcpStream,
                ) -> anyhow::Result<String> {
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        anyhow::ensure!(header.len() < 4096, "fixture request header too large");
                        header.push(stream.read_u8().await?);
                    }
                    Ok(String::from_utf8(header)?.to_ascii_lowercase())
                }
                let (mut stream, _) = listener.accept().await?;
                assert!(
                    read_request(&mut stream)
                        .await?
                        .starts_with("get /archive http/1.1\r\n")
                );
                requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&body[..8]).await?;
                let _stalled_body = stream;
                let mut retained_range = None;
                for attempt in 2..=3 {
                    let (mut stream, _) = listener.accept().await?;
                    let header = read_request(&mut stream).await?;
                    requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let range = header
                        .lines()
                        .find_map(|line| line.strip_prefix("range: bytes="))
                        .context("retained-prefix range header")?;
                    assert!(header.contains("if-range: \"stable\"\r\n"));
                    let offset = range
                        .strip_suffix('-')
                        .context("range suffix")?
                        .parse::<usize>()?;
                    assert!(offset > 0 && offset <= 8);
                    if let Some(previous) = &retained_range {
                        assert_eq!(
                            range, previous,
                            "HTTP 502 must preserve the validated prefix"
                        );
                    } else {
                        retained_range = Some(range.to_string());
                    }
                    if recover && attempt == 3 {
                        stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {offset}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                                    body.len() - offset,
                                    body.len() - 1,
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await?;
                        stream.write_all(&body[offset..]).await?;
                    } else {
                        stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror").await?;
                    }
                }
                Ok::<_, anyhow::Error>(())
            };
            let download = stream_runtime_download_to_temp::<Sha256, _, _>(
                "127.0.0.1",
                |resume| {
                    let client = &client;
                    let url = &url;
                    async move {
                        let mut request = client.get(url);
                        if let Some(resume) = resume {
                            request = request
                                .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                                .header(reqwest::header::IF_RANGE, resume.validator);
                        }
                        Ok(request.send().await?)
                    }
                },
                &dest,
            );
            let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::try_join!(server, download)
            })
            .await?;
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 3);
            if recover {
                let ((), (temporary, digest)) = result?;
                assert_eq!(fs::read(&temporary)?, body);
                assert_eq!(digest, hex::encode(Sha256::digest(body)));
                drop(temporary);
            } else {
                assert!(
                    format!(
                        "{:#}",
                        result.expect_err("three attempts exhaust the shared budget")
                    )
                    .contains("HTTP 502")
                );
            }
            assert!(!dest.exists());
            assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_request_recovers_once_and_preserves_http_refusals()
    -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        for (stalled_requests, status, expected_requests) in [
            (1, "200 OK", 2),
            (0, "404 Not Found", 1),
            (0, "403 Forbidden", 1),
            (usize::MAX, "200 OK", 3),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_millis(500))
                .build()?;
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("runtime.tar.gz");
            let requests = std::sync::atomic::AtomicUsize::new(0);
            let mut held = Vec::new();
            let server = async {
                loop {
                    let (mut stream, _) = listener.accept().await?;
                    let mut request = [0; 4096];
                    let length = stream.read(&mut request).await?;
                    anyhow::ensure!(request[..length].starts_with(b"GET /archive HTTP/1.1\r\n"));
                    let attempt = requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    if attempt <= stalled_requests {
                        held.push(stream);
                    } else {
                        stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture").as_bytes()).await?;
                    }
                }
            };
            let download = stream_runtime_download_to_temp::<Sha256, _, _>(
                "127.0.0.1",
                |_resume| async { Ok(client.get(&url).send().await?) },
                &dest,
            );
            let result = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::select! {
                    result = download => result,
                    result = server => { let result: anyhow::Result<()> = result; result?; anyhow::bail!("fixture server stopped") }
                }
            }).await?;
            assert_eq!(
                requests.load(std::sync::atomic::Ordering::SeqCst),
                expected_requests
            );
            assert_eq!(held.len(), stalled_requests.min(expected_requests));
            drop(held);
            if stalled_requests == usize::MAX {
                let error =
                    result.expect_err("connection failures must exhaust three shared attempts");
                assert!(error.chain().any(|cause| {
                    cause
                        .downcast_ref::<reqwest::Error>()
                        .is_some_and(reqwest::Error::is_timeout)
                }));
            } else if status == "200 OK" {
                let (temporary, digest) = result?;
                assert_eq!(fs::read(&temporary)?, b"fixture");
                assert_eq!(digest, hex::encode(Sha256::digest(b"fixture")));
                drop(temporary);
            } else {
                assert!(
                    format!("{:#}", result.expect_err("HTTP refusal must remain fatal"))
                        .contains(&status[..3])
                );
            }
            assert!(!dest.exists());
            assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_retries_a_truncated_body_before_verifying() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive fixture bytes".to_vec();
        let digest = hex::encode(Sha256::digest(&body));
        let server = async {
            let mut request = [0; 4096];
            // Attempt 1: advertise more bytes than the body contains and close
            // the connection, which surfaces as a mid-stream body error.
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut request).await?;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\ntruncated",
                )
                .await?;
            drop(stream);
            // Attempt 2: the complete body.
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut request).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body).await?;
            Ok::<_, anyhow::Error>(())
        };
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let client = reqwest::Client::builder().no_proxy().build()?;
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |_| {
                let client = client.clone();
                let url = url.clone();
                async move { Ok(client.get(url).send().await?) }
            },
            &dest,
        );
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        let (temporary_path, actual) = download?;
        assert_eq!(actual, digest);
        temporary_path.persist(&dest).map_err(|error| error.error)?;
        assert_eq!(std::fs::read(&dest)?, body);
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_keeps_validated_prefix_across_partial_response() -> anyhow::Result<()>
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for fragmented in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let body = b"runtime archive fixture bytes".to_vec();
            let split = 8;
            let cap = body.len() - 5;
            let digest = hex::encode(Sha256::digest(&body));
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            let (observed, mut offsets) = tokio::sync::mpsc::unbounded_channel();
            let server = async {
                async fn read_request(
                    stream: &mut tokio::net::TcpStream,
                ) -> anyhow::Result<String> {
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        anyhow::ensure!(header.len() < 4096, "fixture header too large");
                        header.push(stream.read_u8().await?);
                    }
                    Ok(String::from_utf8(header)?.to_ascii_lowercase())
                }
                let (mut stream, _) = listener.accept().await?;
                let request_text = read_request(&mut stream).await?;
                anyhow::ensure!(offsets.recv().await == Some(0));
                anyhow::ensure!(!request_text.contains("range:"));
                stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
                stream.write_all(&body[..split]).await?;
                // Keep the first body open until the client's read timeout, as in
                // the Fedora Go archive failure. The next request must resume it.
                let _stalled_body = stream;

                let (mut stream, _) = listener.accept().await?;
                let request_text = read_request(&mut stream).await?;
                let retained = offsets.recv().await.context("observed retained prefix")?;
                anyhow::ensure!(retained > 0 && retained <= split as u64);
                anyhow::ensure!(request_text.contains(&format!("range: bytes={retained}-\r\n")));
                let split = usize::try_from(retained)?;
                anyhow::ensure!(request_text.contains("if-range: \"stable\"\r\n"));
                stream
                .write_all(
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {split}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                        cap - split,
                        cap - 1,
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
                let sent_end = if fragmented { split + 2 } else { cap };
                stream.write_all(&body[split..sent_end]).await?;
                // Deliberately stop within the declared partial body in the second
                // case. TCP writes do not define the bytes the client retained
                // before its read deadline (RFC 9293 section 3.7).
                let _stalled_partial = if fragmented { Some(stream) } else { None };

                let (mut stream, _) = listener.accept().await?;
                let request_text = read_request(&mut stream).await?;
                let retained = offsets
                    .recv()
                    .await
                    .context("observed retained partial body")?;
                anyhow::ensure!(retained >= split as u64 && retained <= sent_end as u64);
                println!(
                    "retained-prefix fixture: fragmented={fragmented} declared_end={cap} observed_offset={retained}"
                );
                anyhow::ensure!(request_text.contains(&format!("range: bytes={retained}-\r\n")));
                let cap = usize::try_from(retained)?;
                anyhow::ensure!(request_text.contains("if-range: \"stable\"\r\n"));
                stream
                .write_all(
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {cap}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                        body.len() - cap,
                        body.len() - 1,
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
                stream.write_all(&body[cap..]).await?;
                Ok::<_, anyhow::Error>(())
            };
            let client = reqwest::Client::builder()
                .no_proxy()
                .read_timeout(std::time::Duration::from_millis(100))
                .build()?;
            let download = stream_runtime_download_to_temp::<Sha256, _, _>(
                "127.0.0.1",
                |resume| {
                    let client = client.clone();
                    let url = url.clone();
                    let observed = observed.clone();
                    let body = body.clone();
                    async move {
                        let retained = resume.as_ref().map_or(0, |range| range.offset);
                        if let Some(range) = &resume {
                            anyhow::ensure!(range.total == body.len() as u64);
                            anyhow::ensure!(range.validator == "\"stable\"");
                        }
                        // Compare the wire request to the driver's retained
                        // offset; the final digest and exact bytes verify that
                        // this prefix was retained once, without gaps/duplication.
                        observed.send(retained)?;
                        let mut request = client.get(url);
                        if let Some(resume) = resume {
                            request = request
                                .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                                .header(reqwest::header::IF_RANGE, resume.validator);
                        }
                        Ok(request.send().await?)
                    }
                },
                &dest,
            );
            let (server, download) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(server, download)
                })
                .await?;
            server?;
            let (temporary_path, actual) = download?;
            assert_eq!(
                actual, digest,
                "the resumed archive must include its first body"
            );
            temporary_path.persist(&dest).map_err(|error| error.error)?;
            assert_eq!(std::fs::read(&dest)?, body);
        }
        Ok(())
    }

    #[test]
    fn runtime_download_production_range_survives_redirects() -> anyhow::Result<()> {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "runtimes::common::tests::runtime_download_production_range_child",
                "--nocapture",
            ])
            .env("OMG_TEST_MODE", "1")
            .env("OMG_RUNTIME_RANGE_FIXTURE_CHILD", "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::ensure!(
            output.status.success()
                && stdout.matches("1 passed; 0 failed; 0 ignored;").count() == 1
                && stdout.lines().filter(|line| *line ==
                    "[omg-runtime-download-child] test=runtimes::common::tests::runtime_download_production_range_child"
                ).count() == 1,
            "production resume probe failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn runtime_download_production_range_child() -> anyhow::Result<()> {
        if std::env::var("OMG_RUNTIME_RANGE_FIXTURE_CHILD").as_deref() != Ok("1") {
            return runtime_download_production_range_survives_redirects();
        }
        tokio::runtime::Runtime::new()?.block_on(runtime_download_production_range_fixture())?;
        println!(
            "[omg-runtime-download-child] test=runtimes::common::tests::runtime_download_production_range_child"
        );
        Ok(())
    }

    async fn runtime_download_production_range_fixture() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        anyhow::ensure!(crate::core::paths::test_mode());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/start", listener.local_addr()?);
        let body = b"runtime production redirect fixture";
        let split = 8;
        let server = async {
            for step in 0..4 {
                let (mut stream, _) = listener.accept().await?;
                let mut request = [0; 4096];
                let length = stream.read(&mut request).await?;
                let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
                anyhow::ensure!(request.contains("accept-encoding: identity\r\n"));
                anyhow::ensure!(request.contains("range: bytes=8-\r\n") == (step >= 2));
                anyhow::ensure!(request.contains("if-range: \"stable\"\r\n") == (step >= 2));
                if step % 2 == 0 {
                    anyhow::ensure!(request.starts_with("get /start http/1.1\r\n"));
                    stream
                        .write_all(b"HTTP/1.1 302 Found\r\nLocation: /archive\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await?;
                } else if step == 1 {
                    anyhow::ensure!(request.starts_with("get /archive http/1.1\r\n"));
                    stream
                        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n", body.len()).as_bytes())
                        .await?;
                    stream.write_all(&body[..split]).await?;
                } else {
                    anyhow::ensure!(request.starts_with("get /archive http/1.1\r\n"));
                    stream
                        .write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {split}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n", body.len() - split, body.len() - 1, body.len()).as_bytes())
                        .await?;
                    stream.write_all(&body[split..]).await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let digest = hex::encode(Sha256::digest(body));
        let download = download_with_progress(&url, &dest, &digest);
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        download?;
        anyhow::ensure!(std::fs::read(dest)? == body);
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_restarts_when_range_is_ignored_or_unvalidated() -> anyhow::Result<()>
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for validator in [Some("\"stable\""), None] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let body = b"runtime archive fixture bytes".to_vec();
            let digest = hex::encode(Sha256::digest(&body));
            let server = async {
                let mut request = [0; 4096];
                let (mut stream, _) = listener.accept().await?;
                let _ = stream.read(&mut request).await?;
                let etag = validator.map_or(String::new(), |value| format!("ETag: {value}\r\n"));
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{etag}Connection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&body[..8]).await?;
                drop(stream);

                let (mut stream, _) = listener.accept().await?;
                let length = stream.read(&mut request).await?;
                let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
                assert_eq!(request.contains("range: bytes=8-\r\n"), validator.is_some());
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"replacement\"\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&body).await?;
                Ok::<_, anyhow::Error>(())
            };
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            let client = reqwest::Client::builder().no_proxy().build()?;
            let download = stream_runtime_download_to_temp::<Sha256, _, _>(
                "127.0.0.1",
                |resume| {
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        let mut request = client.get(url);
                        if let Some(resume) = resume {
                            request = request
                                .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                                .header(reqwest::header::IF_RANGE, resume.validator);
                        }
                        Ok(request.send().await?)
                    }
                },
                &dest,
            );
            let (server, download) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(server, download)
                })
                .await?;
            server?;
            let (temporary_path, actual) = download?;
            assert_eq!(actual, digest);
            temporary_path.persist(&dest).map_err(|error| error.error)?;
            assert_eq!(std::fs::read(&dest)?, body);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_rejects_changed_or_misaligned_ranges() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (validator, start, expected_error) in [
            ("\"changed\"", 8, "range validator changed"),
            ("\"stable\"", 9, "range does not match"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let body = b"runtime archive fixture bytes".to_vec();
            let server = async {
                let mut request = [0; 4096];
                let (mut stream, _) = listener.accept().await?;
                let _ = stream.read(&mut request).await?;
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&body[..8]).await?;
                drop(stream);

                let (mut stream, _) = listener.accept().await?;
                let length = stream.read(&mut request).await?;
                let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
                anyhow::ensure!(request.contains("range: bytes=8-\r\n"));
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{}\r\nETag: {validator}\r\nConnection: close\r\n\r\n",
                            body.len() - 8,
                            body.len() - 1,
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                Ok::<_, anyhow::Error>(())
            };
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            let client = reqwest::Client::builder().no_proxy().build()?;
            let download = stream_runtime_download_to_temp::<Sha256, _, _>(
                "127.0.0.1",
                |resume| {
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        let mut request = client.get(url);
                        if let Some(resume) = resume {
                            request = request
                                .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                                .header(reqwest::header::IF_RANGE, resume.validator);
                        }
                        Ok(request.send().await?)
                    }
                },
                &dest,
            );
            let (server, download) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(server, download)
                })
                .await?;
            server?;
            let error = download.expect_err("unmatched ranges cannot be combined");
            assert!(format!("{error:#}").contains(expected_error), "{error:#}");
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_retries_a_connect_deadline_before_giving_up() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive fixture bytes".to_vec();
        let digest = hex::encode(Sha256::digest(&body));
        let server = async {
            let mut request = [0; 4096];
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut request).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body).await?;
            Ok::<_, anyhow::Error>(())
        };
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let client = reqwest::Client::builder().no_proxy().build()?;
        let attempts = AtomicUsize::new(0);
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |_| {
                let client = client.clone();
                let url = url.clone();
                let attempts = &attempts;
                async move {
                    // First attempt: our DNS deadline elapses before any request
                    // leaves the process, exactly like the Go row in the Debian
                    // sweep lane. The retry must still finish the download.
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        let elapsed = tokio::time::timeout(
                            std::time::Duration::ZERO,
                            std::future::pending::<()>(),
                        )
                        .await
                        .expect_err("zero-duration deadline must elapse");
                        return Err(anyhow::Error::from(elapsed));
                    }
                    Ok(client.get(url).send().await?)
                }
            },
            &dest,
        );
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        let (temporary_path, actual) = download?;
        assert_eq!(actual, digest);
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "exactly one deadline retry must be used"
        );
        temporary_path.persist(&dest).map_err(|error| error.error)?;
        assert_eq!(std::fs::read(&dest)?, body);
        Ok(())
    }

    #[tokio::test]
    async fn runtime_download_connect_retry_keeps_local_refusals_fatal() {
        let elapsed = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("zero-duration deadline must elapse");
        assert!(is_retryable_connect_error(&anyhow::Error::from(elapsed)));
        let timed_out = std::io::Error::new(std::io::ErrorKind::TimedOut, "connect deadline");
        assert!(is_retryable_connect_error(&anyhow::Error::from(timed_out)));
        for permanent in [
            anyhow::anyhow!("Download resolves to a non-public address"),
            anyhow::anyhow!("Download URL must not contain credentials"),
            anyhow::anyhow!("Too many download redirects"),
        ] {
            assert!(
                !is_retryable_connect_error(&permanent),
                "{permanent} must stay fatal instead of being retried"
            );
        }
    }

    #[tokio::test]
    async fn runtime_download_request_ignores_caller_proxy_and_rejects_private_target()
    -> anyhow::Result<()> {
        for resume in [
            None,
            Some(ResumeRequest {
                offset: 1,
                total: 2,
                validator: reqwest::header::HeaderValue::from_static("\"stable\""),
            }),
        ] {
            let error = super::request_runtime_download("https://127.0.0.1/archive", resume)
                .await
                .expect_err("private target must be rejected before any connection");
            assert!(format!("{error:#}").contains("private or local"));
        }
        Ok(())
    }
    use super::*;
    use tempfile::TempDir;

    /// Uninstall removes the version directory, refuses the active
    /// version and missing versions, and never follows a symlinked
    /// version path outside the versions tree.
    #[cfg(unix)]
    #[test]
    fn uninstall_removes_only_inactive_real_version_dirs() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;
        let temp = TempDir::new()?;
        let versions = temp.path();
        for version in ["20.10.0", "22.0.0"] {
            let dir = versions.join(version);
            fs::create_dir_all(dir.join("bin"))?;
            fs::write(dir.join("bin").join("node"), b"fake")?;
            mark_test_runtime_complete(&dir)?;
        }
        symlink(versions.join("20.10.0"), versions.join("current"))?;

        assert!(uninstall_version(versions, "22.0.0").is_ok());
        assert!(!versions.join("22.0.0").exists());
        assert!(versions.join("20.10.0").exists());

        let active = uninstall_version(versions, "20.10.0").expect_err("active refusal");
        assert!(active.to_string().contains("active"), "{active:#}");
        assert!(versions.join("20.10.0").exists());

        let missing = uninstall_version(versions, "99.99.99").expect_err("missing refusal");
        assert!(missing.to_string().contains("not installed"), "{missing:#}");

        symlink(versions.join("20.10.0"), versions.join("9.9.9"))?;
        let linked = uninstall_version(versions, "9.9.9").expect_err("symlink refusal");
        assert!(linked.to_string().contains("not installed"), "{linked:#}");
        fs::remove_file(versions.join("current"))?;
        symlink("9.9.9", versions.join("current"))?;
        let active = uninstall_version(versions, "20.10.0").expect_err("indirect active link");
        assert!(active.to_string().contains("active"), "{active:#}");
        assert!(versions.join("20.10.0").exists());
        Ok(())
    }

    fn tar_archive(entry_type: tar::EntryType) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut bytes);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_mode(0o755);
        header.set_size(if entry_type.is_file() { 4 } else { 0 });
        header.set_cksum();
        builder
            .append_data(&mut header, "runtime/bin/tool", &b"tool"[..])
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        bytes
    }

    #[test]
    fn github_release_decodes_runtime_specific_payload_subsets() {
        let minimal: GithubRelease = serde_json::from_str(
            r#"{"tag_name":"v1.2.3","assets":[{"name":"runtime.zip","digest":"sha256:abc"}]}"#,
        )
        .unwrap();
        assert!(!minimal.prerelease);
        assert!(minimal.assets[0].browser_download_url.is_none());

        let downloadable: GithubRelease = serde_json::from_str(
            r#"{"tag_name":"v1.2.3","prerelease":true,"assets":[{"name":"runtime.tgz","browser_download_url":"https://example.invalid/runtime.tgz"}]}"#,
        )
        .unwrap();
        assert!(downloadable.prerelease);
        assert_eq!(
            downloadable.assets[0].browser_download_url.as_deref(),
            Some("https://example.invalid/runtime.tgz")
        );
    }

    #[test]
    fn github_rate_limit_diagnostic_fires_only_on_exhaustion() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "x-ratelimit-remaining",
            reqwest::header::HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-ratelimit-reset",
            reqwest::header::HeaderValue::from_static("1893456000"),
        );
        let message =
            github_rate_limit_diagnostic(reqwest::StatusCode::FORBIDDEN, &headers).unwrap();
        assert!(message.contains("rate limit exhausted"));
        assert!(message.contains("1893456000"));

        *headers.get_mut("x-ratelimit-remaining").unwrap() =
            reqwest::header::HeaderValue::from_static("4999");
        assert!(
            github_rate_limit_diagnostic(reqwest::StatusCode::FORBIDDEN, &headers).is_none(),
            "remaining quota must not read as exhaustion"
        );
        *headers.get_mut("x-ratelimit-remaining").unwrap() =
            reqwest::header::HeaderValue::from_static("0");
        assert!(
            github_rate_limit_diagnostic(reqwest::StatusCode::OK, &headers).is_none(),
            "a successful final request must remain usable"
        );
    }

    #[tokio::test]
    async fn github_release_http_failures_never_return_partial_catalogs() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // The first page is valid. A later failure must invalidate the entire
        // discovery, rather than presenting an incomplete version catalog.
        for (status, headers, body, expected) in [
            (
                "403 Forbidden",
                "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1893456000\r\n",
                "{}",
                "rate limit exhausted",
            ),
            (
                "429 Too Many Requests",
                "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1893456000\r\n",
                "{}",
                "rate limit exhausted",
            ),
            (
                "403 Forbidden",
                "X-RateLimit-Remaining: 4999\r\n",
                "{}",
                "403 Forbidden",
            ),
            (
                "500 Internal Server Error",
                "",
                "{}",
                "500 Internal Server Error",
            ),
            (
                "200 OK",
                "",
                "not-json",
                "Failed to parse GitHub releases payload",
            ),
            (
                "200 OK",
                "",
                "{\"message\":\"not a release list\"}",
                "Failed to parse GitHub releases payload",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/releases", listener.local_addr()?);
            let client = reqwest::Client::builder().no_proxy().build()?;
            let server = async {
                for page in 1..=2 {
                    let (mut stream, _) = listener.accept().await?;
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).await?;
                    anyhow::ensure!(
                        request == format!("GET /releases?per_page=1&page={page} HTTP/1.1\r\n"),
                        "Unexpected release request: {request}"
                    );
                    let mut user_agent = false;
                    loop {
                        let mut line = String::new();
                        anyhow::ensure!(
                            reader.read_line(&mut line).await? > 0,
                            "Incomplete request"
                        );
                        if line == "\r\n" {
                            break;
                        }
                        if line.to_ascii_lowercase().starts_with("user-agent:") {
                            user_agent = line.trim().ends_with(GITHUB_USER_AGENT);
                        }
                    }
                    anyhow::ensure!(user_agent, "Missing runtime discovery user agent");
                    let (response_status, response_headers, payload) = if page == 1 {
                        ("200 OK", "", "[{\"tag_name\":\"v1.0.0\"}]")
                    } else {
                        (status, headers, body)
                    };
                    stream.write_all(format!(
                        "HTTP/1.1 {response_status}\r\n{response_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    ).as_bytes()).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let (result, served) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    fetch_github_releases(&client, &url, 1, 4, |_| false),
                    server
                )
            })
            .await
            .context("Release failure fixture timed out")?;
            served?;
            let error = format!(
                "{:#}",
                result.expect_err("A failed page must not return partial releases")
            );
            assert!(error.contains(expected), "{status}: {error}");
            if headers.contains("Remaining: 0") {
                assert!(
                    error.contains("1893456000"),
                    "Reset diagnostic missing: {error}"
                );
            } else {
                assert!(
                    !error.contains("rate limit exhausted"),
                    "Misclassified failure: {error}"
                );
                assert!(error.contains(&url), "Missing source context: {error}");
            }
        }
        Ok(())
    }

    #[test]
    fn normalize_version_accepts_common_v_prefix_case() {
        assert_eq!(normalize_version("v1.2.3"), "1.2.3");
        assert_eq!(normalize_version("V1.2.3"), "1.2.3");
        assert_eq!(normalize_version("version1"), "version1");
    }

    #[test]
    fn test_version_cmp() {
        assert_eq!(version_cmp("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(version_cmp("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(version_cmp("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(version_cmp("22.0.0", "20.10.0"), Ordering::Greater);
        assert_eq!(version_cmp("1.0.0-beta.2", "1.0.0"), Ordering::Less);
        assert_eq!(version_cmp("1.0.0-rc.10", "1.0.0-rc.2"), Ordering::Greater);
    }

    #[test]
    fn sort_versions_desc_by_orders_newest_first_with_tie_breaker() {
        let mut empty: Vec<ReleaseVersion> = Vec::new();
        sort_versions_desc_by(&mut empty, |item| item.version.as_str());
        assert!(empty.is_empty());

        let mut items = vec![
            ReleaseVersion {
                version: "1.2.0".to_string(),
                prerelease: false,
            },
            ReleaseVersion {
                version: "1.10.0".to_string(),
                prerelease: false,
            },
            ReleaseVersion {
                version: "1.2.0-rc.1".to_string(),
                prerelease: true,
            },
            ReleaseVersion {
                version: "1.0.0".to_string(),
                prerelease: false,
            },
            ReleaseVersion {
                version: "1.0".to_string(),
                prerelease: false,
            },
        ];
        sort_versions_desc_by(&mut items, |item| item.version.as_str());
        let ordered: Vec<&str> = items.iter().map(|item| item.version.as_str()).collect();
        assert_eq!(ordered, ["1.10.0", "1.2.0", "1.2.0-rc.1", "1.0", "1.0.0"]);

        let stable = stable_release_names(&items);
        assert_eq!(stable, ["1.10.0", "1.2.0", "1.0", "1.0.0"]);
        assert_eq!(
            pick_latest_stable_release(items.clone()).as_deref(),
            Some("1.10.0")
        );
        assert_eq!(
            pick_latest_stable_release(vec![ReleaseVersion {
                version: "2.0.0-rc.1".to_string(),
                prerelease: true,
            }]),
            None
        );
    }

    #[test]
    fn checksum_for_filename_extracts_unique_digest_and_rejects_ambiguous_or_missing() {
        let digest = "a".repeat(64);
        let upper = "A".repeat(64);
        let manifest = format!(
            "{digest}  tool.tar.gz\n{}  other.tar.gz\n{digest}  tool.tar.gz extra\n",
            "b".repeat(64)
        );
        assert_eq!(
            checksum_for_filename(&manifest, "tool.tar.gz", "test manifest").unwrap(),
            digest
        );
        let prefixed = format!("sha256:{upper}  tool.tar.gz\n");
        assert_eq!(
            checksum_for_filename(&prefixed, "tool.tar.gz", "test manifest").unwrap(),
            digest
        );
        let missing = checksum_for_filename(&manifest, "missing.tar.gz", "test manifest")
            .expect_err("missing entry must fail");
        assert!(missing.to_string().contains("Checksum not found"));

        let empty_err = checksum_for_filename("", "tool.tar.gz", "test manifest")
            .expect_err("empty manifest must fail");
        assert!(empty_err.to_string().contains("Checksum not found"));

        let invalid = "not-a-digest  tool.tar.gz\n";
        let invalid_err = checksum_for_filename(invalid, "tool.tar.gz", "test manifest")
            .expect_err("invalid digest must fail");
        assert!(invalid_err.to_string().contains("Invalid SHA-256 digest"));

        let duplicate = format!("{digest}  tool.tar.gz\n{digest}  tool.tar.gz\n");
        let dup_err = checksum_for_filename(&duplicate, "tool.tar.gz", "test manifest")
            .expect_err("duplicate entries must fail");
        assert!(dup_err.to_string().contains("Duplicate checksum entries"));
    }

    #[test]
    fn equal_runtime_versions_have_a_deterministic_directory_order() {
        let temp = TempDir::new().unwrap();
        for version in ["1.0", "1.0.0"] {
            fs::create_dir(temp.path().join(version)).unwrap();
            mark_test_runtime_complete(&temp.path().join(version)).unwrap();
        }
        assert_eq!(
            list_installed_versions(temp.path()).unwrap(),
            ["1.0.0", "1.0"]
        );
        let mut versions = ["1.0".to_string(), "1.0.0".to_string()];
        versions.sort_by(|a, b| version_cmp(b, a).then_with(|| b.cmp(a)));
        assert_eq!(versions, ["1.0.0", "1.0"]);
    }

    #[test]
    fn version_cmp_preserves_oversized_numeric_components() {
        assert_eq!(version_cmp("1.42949672960.0", "1.9.0"), Ordering::Greater);
        assert_eq!(
            version_cmp("1.00000000000000000010", "1.9"),
            Ordering::Greater
        );
    }

    #[test]
    fn version_cmp_orders_a_non_semver_prerelease_below_its_release() {
        // These fall through to the vendor-format comparison because the
        // four-component / two-component forms do not parse as semver. Before
        // the fix, `numeric_parts` kept the digits trailing the separator, so
        // `1.2.3.4-rc1` reduced to ["1","2","3","4","1"] and outranked
        // `1.2.3.4`.
        assert_eq!(version_cmp("1.2.3.4-rc1", "1.2.3.4"), Ordering::Less);
        assert_eq!(version_cmp("1.2.3.4", "1.2.3.4-rc1"), Ordering::Greater);
        assert_eq!(version_cmp("2024.01-beta", "2024.01"), Ordering::Less);
        assert_eq!(version_cmp("3.12.0-beta.2", "3.12.0"), Ordering::Less);
    }

    #[test]
    fn version_cmp_keeps_distinct_release_lines_ordered_across_pre_release_markers() {
        // The numeric core must decide first: a pre-release marker on a newer
        // line still outranks an older final release.
        assert_eq!(version_cmp("3.15.0rc1", "3.14.0"), Ordering::Greater);
        assert_eq!(version_cmp("3.12.0-beta1", "3.13.0"), Ordering::Less);
        assert_eq!(version_cmp("1.0.0-rc.10", "1.0.0-rc.2"), Ordering::Greater);
    }

    #[test]
    fn version_cmp_ignores_distro_and_build_suffixes_when_ordering() {
        // A packaging suffix is not a pre-release, so numeric ordering decides.
        assert_eq!(
            version_cmp("1.0.0-1ubuntu1", "1.0.0-1ubuntu2"),
            Ordering::Less
        );
        assert_eq!(
            version_cmp("1.0.0-1.fc39", "1.0.0-1.fc38"),
            Ordering::Greater
        );
        assert_eq!(
            version_cmp("1.0.0-1ubuntu1", "1.0.0-2ubuntu1"),
            Ordering::Less
        );
    }

    #[test]
    fn resolve_partial_version_breaks_ties_independently_of_input_order() {
        // `3.12` and `3.12.0` compare Equal, so the winner used to be decided
        // by the position in the vendor's remote list. It must not be.
        let forward = ["3.12".to_string(), "3.12.0".to_string()];
        let reversed = ["3.12.0".to_string(), "3.12".to_string()];
        let from_forward = resolve_partial_version(&forward, "3.12").expect("match");
        let from_reversed = resolve_partial_version(&reversed, "3.12").expect("match");
        assert_eq!(
            from_forward, from_reversed,
            "candidate order from a remote index must not change the resolution"
        );
        assert_eq!(from_forward, "3.12.0");
    }

    #[test]
    fn ordering_mixed_counterexample_has_no_cycle() {
        let a = "1.2.3-alpha10";
        let b = "1.2.3-alpha2";
        let c = "1.2.3alpha3";
        assert_eq!(version_cmp(a, b), Ordering::Less);
        assert_eq!(version_cmp(c, a), Ordering::Less);
        assert_eq!(version_cmp(c, b), Ordering::Less);
    }

    #[test]
    fn ordering_stage_sequence_prefix_and_metadata_contracts() {
        for (a, b) in [
            ("1.2.3.4-rc1", "1.2.3.4-alpha2"),
            ("1.2.3.4-beta1", "1.2.3.4-alpha99"),
            ("1.2.3.4-rc10", "1.2.3.4-rc2"),
            ("1.2.3alpha10", "1.2.3alpha2"),
            ("v1.2.3.4", "1.2.3.4rc1"),
            ("V1.2.3.4", "1.2.3.4rc1"),
            ("1.2.3.4-rc99999999999999999999", "1.2.3.4-rc10"),
        ] {
            assert_eq!(version_cmp(a, b), Ordering::Greater, "{a}, {b}");
            assert_eq!(version_cmp(b, a), Ordering::Less, "{b}, {a}");
        }
        assert_eq!(version_cmp("1.2.3-alpha10", "1.2.3-alpha2"), Ordering::Less);
        for (a, b) in [
            ("v1.0.0+99", "V1.0.0+2"),
            ("v1.2.3.4-rc1+build99", "1.2.3.4-rc1+build2"),
            ("v1.2.3.4", "V1.2.3.4+build999"),
        ] {
            assert_eq!(version_cmp(a, b), Ordering::Equal, "{a}, {b}");
        }
    }

    #[test]
    fn ordering_mixed_catalog_obeys_comparison_laws() {
        let temp = TempDir::new().unwrap();
        for version in ["1.2.3alpha3", "1.2.3-alpha10", "1.2.3-alpha2"] {
            fs::create_dir(temp.path().join(version)).unwrap();
            mark_test_runtime_complete(&temp.path().join(version)).unwrap();
        }
        assert_eq!(
            list_installed_versions(temp.path()).unwrap(),
            ["1.2.3-alpha2", "1.2.3-alpha10", "1.2.3alpha3"]
        );
        let versions = [
            "1.2.3-alpha10",
            "1.2.3-alpha2",
            "1.2.3alpha3",
            "1.2.3alpha2",
            "1.2.3-alpha.2",
            "1.2.3-alpha.10",
            "1.2.3-beta1",
            "1.2.3-1",
            "1.2.3-rc.2",
            "1.2.3rc10",
            "1.2.3",
            "v1.2.3+build99",
            "V1.2.3+build2",
            "1.2.3.0",
            "1.2.3.0-alpha2",
            "1.2.3.0-rc1",
            "1.2.3.0-rc10",
            "1.2.3.4-rc2",
            "1.2.3.4-rc10",
            "v1.2.3.4-rc10+build2",
            "1.2.3.4",
            "V1.2.3.4+build999",
            "1.2.3.4-1ubuntu1",
            "1.2.3.4-1ubuntu2",
            "1.2.3.4-1.fc39",
            "1.2.3.4-2ubuntu1",
            "1.2.4",
            "1.42949672960.0",
            "1.00000000000000000010",
        ];
        for a in versions {
            assert_eq!(version_cmp(a, a), Ordering::Equal);
            for b in versions {
                let ab = version_cmp(a, b);
                assert_eq!(ab, version_cmp(b, a).reverse(), "{a}, {b}");
                for c in versions {
                    if ab != Ordering::Greater && version_cmp(b, c) != Ordering::Greater {
                        assert_ne!(version_cmp(a, c), Ordering::Greater, "{a} <= {b} <= {c}");
                    }
                    if ab == Ordering::Equal {
                        assert_eq!(version_cmp(a, c), version_cmp(b, c), "{a} == {b}, {c}");
                    }
                }
            }
        }
    }

    #[test]
    fn ordering_partial_resolution_is_permutation_independent() {
        let candidates = ["3.12", "3.12.0", "v3.12.0"];
        for a in 0..3 {
            for b in 0..3 {
                for c in 0..3 {
                    if a != b && a != c && b != c {
                        let versions =
                            [candidates[a], candidates[b], candidates[c]].map(str::to_owned);
                        assert_eq!(
                            resolve_partial_version(&versions, "3.12").as_deref(),
                            Some("3.12.0")
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_version_cmp_partial() {
        assert_eq!(version_cmp("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("1", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("2", "1.9.9"), Ordering::Greater);
    }

    #[test]
    fn runtime_download_size_is_bounded_even_without_content_length() {
        assert_eq!(bounded_download_size(10, 5).unwrap(), 15);
        assert!(bounded_download_size(MAX_RUNTIME_DOWNLOAD_BYTES, 1).is_err());
    }

    #[test]
    fn vendor_download_filename_must_be_one_component() {
        assert_eq!(
            validate_download_filename("runtime.tar.gz").unwrap(),
            "runtime.tar.gz"
        );
        for hostile in [
            "",
            ".",
            "..",
            "../runtime.tar.gz",
            "nested/runtime.tar.gz",
            "nested\\runtime.tar.gz",
            "/runtime.tar.gz",
            "runtime\0.tar.gz",
        ] {
            assert!(
                validate_download_filename(hostile).is_err(),
                "hostile vendor filename must fail: {hostile:?}"
            );
        }
    }

    #[test]
    fn test_normalize_version() {
        assert_eq!(normalize_version("v1.0.0"), "1.0.0");
        assert_eq!(normalize_version("1.0.0"), "1.0.0");
        assert_eq!(normalize_version("v22.0.0"), "22.0.0");
        assert_eq!(normalize_version("latest"), "latest");
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(
            extract_domain("https://nodejs.org/dist/v20.0.0/node.tar.gz"),
            "nodejs.org"
        );
        assert_eq!(extract_domain("https://github.com/foo/bar"), "github.com");
        assert_eq!(
            extract_domain("https://user:secret@example.com/file"),
            "example.com"
        );
        assert_eq!(
            extract_domain("https://example.com?token=secret"),
            "example.com"
        );
        assert_eq!(extract_domain("https://example.com#secret"), "example.com");
        assert_eq!(
            extract_domain("https://example.com:8443/file"),
            "example.com"
        );
        assert_eq!(extract_domain("invalid-url"), "unknown-host");
        assert_eq!(extract_domain("file:///private-path"), "unknown-host");
    }

    #[test]
    fn parse_sha256_digest_accepts_a_vendor_manifest_line() -> Result<()> {
        let digest = "A".repeat(64);
        assert_eq!(
            parse_sha256_digest(
                &format!("{digest}  node-v20.0.0-linux-x64.tar.xz"),
                "nodejs.org"
            )?,
            digest.to_lowercase()
        );
        // Digest-only payloads (go.dev style) are also accepted.
        assert_eq!(
            parse_sha256_digest(&digest, "go.dev")?,
            digest.to_lowercase()
        );
        assert_eq!(
            parse_sha256_digest(&format!("sha256:{digest}"), "GitHub")?,
            digest.to_lowercase()
        );
        Ok(())
    }

    #[test]
    fn parse_sha512_digest_accepts_dotnet_metadata_hashes() -> Result<()> {
        let digest = "B".repeat(128);
        assert_eq!(
            parse_sha512_digest(&digest, "builds.dotnet.microsoft.com")?,
            digest.to_lowercase()
        );
        assert_eq!(
            parse_sha512_digest(&format!("sha512:{digest}"), "builds.dotnet.microsoft.com")?,
            digest.to_lowercase()
        );
        assert!(parse_sha512_digest(&"C".repeat(64), "builds.dotnet.microsoft.com").is_err());
        assert!(parse_sha512_digest("not-a-hash", "builds.dotnet.microsoft.com").is_err());
        Ok(())
    }

    #[test]
    fn is_partial_version_accepts_only_numeric_prefixes() {
        assert!(is_partial_version("20"));
        assert!(is_partial_version("3.12"));
        assert!(is_partial_version("v20"));
        assert!(!is_partial_version("20.10.0"));
        assert!(!is_partial_version("latest"));
        assert!(!is_partial_version("1.22rc1"));
        assert!(!is_partial_version("garbage"));
        assert!(!is_partial_version(""));
        assert!(!is_partial_version("20."));
        assert!(!is_partial_version("1.2.3.4"));
    }

    #[test]
    fn resolve_partial_version_major_only_picks_the_newest_match() {
        let available = ["19.0.0", "20.10.0", "20.1.0", "20.0.0"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            resolve_partial_version(&available, "20").as_deref(),
            Some("20.10.0")
        );
    }

    #[test]
    fn resolve_partial_version_minor_picks_the_newest_patch() {
        let available = ["3.12.0", "3.12.7", "3.11.9"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            resolve_partial_version(&available, "3.12").as_deref(),
            Some("3.12.7")
        );
    }

    #[test]
    fn resolve_partial_version_passes_exact_versions_through() {
        let available = ["20.10.0", "20.10.0.1", "20.11.0"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            resolve_partial_version(&available, "20.10.0").as_deref(),
            Some("20.10.0")
        );
    }

    #[test]
    fn resolve_partial_version_returns_none_without_a_match() {
        let available = vec!["19.0.0".to_string()];
        assert_eq!(resolve_partial_version(&available, "20"), None);
        // An exact request missing from the vendor list also misses.
        assert_eq!(resolve_partial_version(&available, "20.0.0"), None);
    }

    #[test]
    fn version_request_preserves_partial_when_catalog_has_only_repeated_prefixes() {
        for malformed in ["vv20.99.0", "VV20.99.0", "vV20.99.0", "Vv20.99.0"] {
            let available = vec![malformed.to_owned()];
            assert_eq!(
                crate::runtimes::resolve_version_request(&available, "20"),
                "20",
                "malformed catalog entry {malformed:?} must not resolve the request"
            );
        }
    }

    #[test]
    fn version_request_selects_valid_release_from_mixed_prefix_catalog() {
        let available = [
            "vv20.99.0",
            "VV20.98.0",
            "vV20.97.0",
            "Vv20.96.0",
            "20.10.0",
            "v20.11.0",
        ]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
        assert_eq!(
            crate::runtimes::resolve_version_request(&available, "20"),
            "20.11.0"
        );
    }

    #[test]
    fn version_request_accepts_single_lowercase_and_uppercase_prefixes() {
        for available in [vec!["v20.10.0".to_owned()], vec!["V20.10.0".to_owned()]] {
            assert_eq!(
                crate::runtimes::resolve_version_request(&available, "20"),
                "20.10.0"
            );
        }
    }

    #[test]
    fn resolve_partial_version_matches_on_component_boundaries() {
        let available = ["3.120.0", "3.12.1"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            resolve_partial_version(&available, "3.12").as_deref(),
            Some("3.12.1")
        );
    }

    #[test]
    fn resolve_partial_version_rejects_garbage_input() {
        let available = vec!["20.10.0".to_string()];
        for garbage in ["", "garbage", "20.x", "1.2.3.4", "20-rc"] {
            assert_eq!(
                resolve_partial_version(&available, garbage),
                None,
                "garbage request {garbage:?} must not resolve"
            );
        }
    }

    #[test]
    fn resolve_partial_version_is_order_independent() {
        let ascending = ["20.0.0", "20.10.0"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let mut descending = ascending.clone();
        descending.reverse();
        assert_eq!(
            resolve_partial_version(&ascending, "20"),
            resolve_partial_version(&descending, "20")
        );
    }

    #[test]
    fn parse_sha256_digest_rejects_malformed_values() {
        assert!(parse_sha256_digest("not-a-digest", "nodejs.org").is_err());
        assert!(parse_sha256_digest(&"a".repeat(63), "nodejs.org").is_err());
        assert!(parse_sha256_digest(&"z".repeat(64), "nodejs.org").is_err());
    }

    #[test]
    fn pending_runtime_is_neither_listed_activated_nor_removed() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let version = temp.path().join("1.0.0");
        fs::create_dir_all(version.join("bin"))?;
        fs::write(version.join("bin/tool"), b"fixture")?;
        mark_test_runtime_complete(&version)?;
        fs::write(version.join(INSTALL_PENDING_MARKER), b"")?;
        assert!(!is_valid_version_dir(&version));
        assert!(list_installed_versions(temp.path())?.is_empty());
        assert!(activate_version(temp.path(), "1.0.0", Path::new("bin/tool")).is_err());
        assert!(uninstall_version(temp.path(), "1.0.0").is_err());
        assert!(version.exists());
        fs::remove_file(version.join(INSTALL_PENDING_MARKER))?;
        assert!(is_valid_version_dir(&version));
        assert_eq!(list_installed_versions(temp.path())?, vec!["1.0.0"]);
        Ok(())
    }

    #[test]
    fn interrupted_final_directory_is_not_an_install() -> Result<()> {
        let temp = TempDir::new()?;
        let versions = temp.path().join("python");
        let version = versions.join("3.12.0");
        fs::create_dir_all(version.join("bin"))?;
        std::os::unix::fs::symlink("3.12.0", versions.join("current"))?;

        assert!(list_installed_versions(&versions)?.is_empty());
        assert_eq!(get_current_version(&versions), None);
        let error = set_current_version(&versions, "3.12.0").unwrap_err();
        assert!(error.to_string().contains("is not installed"));
        fs::remove_file(versions.join("current"))?;
        let error = uninstall_version(&versions, "3.12.0").unwrap_err();
        assert!(error.to_string().contains("if you own it, move it aside"));
        assert!(version.join("bin").is_dir());
        Ok(())
    }

    #[test]
    fn legacy_runtime_requires_a_contained_executable_and_no_invalid_marker() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let temp = TempDir::new()?;
        for (runtime, relative) in [
            ("python", "bin/python3"),
            ("bun", "bun"),
            ("dotnet", "dotnet"),
            ("swift", "usr/bin/swift"),
            ("ripgrep", "bin/rg"),
        ] {
            let versions = temp.path().join(runtime);
            let version = versions.join("1.0.0");
            let launcher = version.join(relative);
            fs::create_dir_all(launcher.parent().unwrap())?;
            let executable = version.join("launcher");
            fs::write(&executable, b"#!/bin/sh\n")?;
            symlink(&executable, &launcher)?;
            assert!(!is_valid_version_dir(&version), "{runtime}");
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
            assert_eq!(list_installed_versions(&versions)?, ["1.0.0"], "{runtime}");

            let marker = version.join(INSTALL_MARKER);
            symlink(&executable, &marker)?;
            assert!(!is_valid_version_dir(&version), "{runtime}");
            fs::remove_file(&marker)?;
            fs::create_dir(&marker)?;
            assert!(!is_valid_version_dir(&version), "{runtime}");
            fs::remove_dir(&marker)?;
            fs::remove_file(&launcher)?;
            let outside = temp.path().join("outside").join(runtime);
            fs::create_dir_all(outside.parent().unwrap())?;
            fs::rename(&executable, &outside)?;
            symlink(&outside, &launcher)?;
            assert!(!is_valid_version_dir(&version), "{runtime}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_runtime_requires_a_utf8_runtime_directory_name() -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let temp = TempDir::new()?;
        let version = temp
            .path()
            .join(std::ffi::OsStr::from_bytes(b"\xff"))
            .join("1.0.0");
        fs::create_dir_all(&version)?;
        assert!(!is_valid_version_dir(&version));
        Ok(())
    }

    #[test]
    fn unavailable_install_destination_reports_the_inspection_error() -> Result<()> {
        let temp = TempDir::new()?;
        let parent = temp.path().join("existing-file");
        fs::write(&parent, b"unchanged")?;
        let error = require_unoccupied_install_destination(&parent.join("1.0.0")).unwrap_err();
        assert!(error.to_string().contains("left untouched"));
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(fs::read(parent)?, b"unchanged");
        Ok(())
    }

    #[test]
    fn activation_and_removal_share_a_mutation_lease() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let version = temp.path().join("1.0.0");
        fs::create_dir(&version)?;
        let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
        assert!(set_current_version(temp.path(), "1.0.0").is_err());
        assert!(uninstall_version(temp.path(), "1.0.0").is_err());
        assert!(version.exists());
        drop(lease);
        prepare_runtime_fixture(&version, &version, "1.0.0")?;
        set_current_version(temp.path(), "1.0.0")?;
        assert!(uninstall_version(temp.path(), "1.0.0").is_err());
        assert!(version.exists());
        Ok(())
    }

    #[test]
    fn runtime_lease_release_is_not_delayed_by_a_duplicate_descriptor() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
        let inherited = lease.file.try_clone()?;
        drop(lease);
        let _next = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
        drop(inherited);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_lease_drop_reports_os_fault_without_unlocking_another_owner() -> anyhow::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl<'a> MakeWriter<'a> for Capture {
            type Writer = <Mutex<Vec<u8>> as MakeWriter<'a>>::Writer;

            fn make_writer(&'a self) -> Self::Writer {
                MakeWriter::make_writer(self.0.as_ref())
            }
        }

        let temp = TempDir::new()?;
        let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_PATH)
            .open(temp.path().join(".mutation.lock"))?;
        assert_eq!(file.metadata()?.ino(), lease.file.metadata()?.ino());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .without_time()
            .with_ansi(false)
            .with_writer(Capture(Arc::clone(&captured)))
            .finish();
        // O_PATH remains a valid owned handle, but cannot unlock. Inject it only into this fault fixture.
        tracing::subscriber::with_default(subscriber, || drop(RuntimeLease { file }));
        let log = String::from_utf8(captured.lock().unwrap().clone())?;
        assert!(log.contains("WARN"));
        assert!(log.contains("Failed to release runtime lease"));
        assert!(log.contains(&io::Error::from_raw_os_error(nix::libc::EBADF).to_string()));

        let error = try_lock_runtime_file(temp.path(), ".mutation.lock")
            .expect_err("failed unlock must preserve the real owner's lease");
        assert!(matches!(
            error.downcast_ref::<fs::TryLockError>(),
            Some(fs::TryLockError::WouldBlock)
        ));
        drop(lease);
        let _next = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
        Ok(())
    }

    #[test]
    fn runtime_install_lease_excludes_concurrent_recovery() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let lease = try_lock_runtime_install(temp.path(), "1.0.0")?;
        assert!(try_lock_runtime_install(temp.path(), "1.0.0").is_err());
        drop(lease);
        let _next = try_lock_runtime_install(temp.path(), "1.0.0")?;
        Ok(())
    }

    #[tokio::test]
    async fn gzip_explicit_budget_covers_the_complete_decompressed_stream() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let raw = tar_archive(tar::EntryType::Regular);
        let length = u64::try_from(raw.len())?;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut encoder, &raw)?;
        let archive = temp.path().join("runtime.tar.gz");
        fs::write(&archive, encoder.finish()?)?;
        for (name, budget, accepted) in [
            ("below", length - 1, false),
            ("exact", length, true),
            ("above", length + 1, true),
        ] {
            let output = temp.path().join(name);
            let result = extract_tar_gz_with_budget(&archive, &output, 1, budget).await;
            if accepted {
                result.expect("complete archive within its finite budget");
                assert_eq!(fs::read(output.join("bin/tool"))?, b"tool");
            } else {
                let error = result.expect_err("even one byte beyond the stream budget must refuse");
                assert!(format!("{error:#}").contains("configured limit"));
            }
        }
        assert_eq!(MAX_DECOMPRESSED_BYTES, 2 * 1024 * 1024 * 1024);
        let default_output = temp.path().join("default");
        extract_tar_gz(&archive, &default_output, 1).await?;
        assert_eq!(fs::read(default_output.join("bin/tool"))?, b"tool");
        Ok(())
    }

    #[test]
    fn gzip_finalization_rejects_invalid_streams() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let mut raw = tar_archive(tar::EntryType::Regular);
        raw.resize(raw.len() + 64 * 1024, 0);
        let encode = |bytes: &[u8]| -> anyhow::Result<Vec<u8>> {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut encoder, bytes)?;
            Ok(encoder.finish()?)
        };
        let valid = encode(&raw)?;
        let archive_path = temp.path().join("runtime.tar.gz");
        fs::write(&archive_path, &valid)?;
        extract_component_tar_gz(
            &archive_path,
            &temp.path().join("valid"),
            MAX_DECOMPRESSED_BYTES,
            &|path| stripped_archive_path(path, 1),
        )?;
        assert_eq!(fs::read(temp.path().join("valid/bin/tool"))?, b"tool");

        let mut crc = valid.clone();
        let crc_offset = crc.len() - 8;
        crc[crc_offset] ^= 1;
        let mut size = valid.clone();
        let size_offset = size.len() - 1;
        size[size_offset] ^= 1;
        let mut truncated = valid.clone();
        truncated.truncate(truncated.len() - 8);
        let mut extra_member = valid;
        extra_member.extend_from_slice(&crc);
        for (name, bytes) in [
            ("crc", crc),
            ("size", size),
            ("truncated", truncated),
            ("extra-member", extra_member),
        ] {
            fs::write(&archive_path, bytes)?;
            assert!(
                extract_component_tar_gz(
                    &archive_path,
                    &temp.path().join(name),
                    MAX_DECOMPRESSED_BYTES,
                    &|path| stripped_archive_path(path, 1),
                )
                .is_err(),
                "invalid gzip {name} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn gzip_finalization_charges_post_tar_output_to_budget() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let mut raw = tar_archive(tar::EntryType::Regular);
        let budget = u64::try_from(raw.len() + 512)?;
        raw.resize(raw.len() + 64 * 1024, 0);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut encoder, &raw)?;
        let archive_path = temp.path().join("runtime.tar.gz");
        fs::write(&archive_path, encoder.finish()?)?;
        assert!(
            extract_component_tar_gz(&archive_path, &temp.path().join("out"), budget, &|path| {
                stripped_archive_path(path, 1)
            },)
            .is_err(),
            "output after TAR termination must still consume the decompression budget"
        );
        Ok(())
    }

    fn tar_archive_with_symlink(target: &str) -> anyhow::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut bytes);

        let mut file_header = tar::Header::new_gnu();
        file_header.set_entry_type(tar::EntryType::Regular);
        file_header.set_mode(0o755);
        file_header.set_size(4);
        file_header.set_cksum();
        builder.append_data(&mut file_header, "runtime/lib/tool", &b"tool"[..])?;

        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_mode(0o755);
        link_header.set_size(0);
        link_header.set_link_name(target)?;
        link_header.set_cksum();
        builder.append_data(&mut link_header, "runtime/bin/tool", std::io::empty())?;
        builder.finish()?;
        drop(builder);
        Ok(bytes)
    }

    #[tokio::test]
    async fn tar_gz_extraction_rejects_escaping_symlinks() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.tar.gz");
        let gz = {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut encoder, &tar_archive_with_symlink("../../outside")?)?;
            encoder.finish()?
        };
        fs::write(&archive_path, gz)?;

        let error = extract_tar_gz(&archive_path, temp.path().join("out").as_path(), 1)
            .await
            .expect_err("escaping symlink entries must be rejected");
        assert!(
            error
                .to_string()
                .contains("escapes the extraction directory")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tar_gz_extraction_rejects_composed_symlink_escape() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        fs::write(temp.path().join("victim"), b"untouched")?;
        let archive_path = temp.path().join("runtime.tar.gz");
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (name, target) in [
            ("runtime/a", "."),
            ("runtime/usr/bin/swift", "../../a/../victim"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_mode(0o777);
            header.set_size(0);
            header.set_link_name(target)?;
            header.set_cksum();
            builder.append_data(&mut header, name, std::io::empty())?;
        }
        fs::write(&archive_path, builder.into_inner()?.finish()?)?;
        let error = extract_tar_gz(&archive_path, &temp.path().join("out"), 1)
            .await
            .expect_err("composed escape must fail");
        assert!(
            error
                .to_string()
                .contains("escapes the extraction directory")
        );
        assert_eq!(fs::read(temp.path().join("victim"))?, b"untouched");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tar_gz_extraction_accepts_internal_symlinks() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.tar.gz");
        let gz = {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut encoder, &tar_archive_with_symlink("../lib/tool")?)?;
            encoder.finish()?
        };
        fs::write(&archive_path, gz)?;

        let output = temp.path().join("out");
        extract_tar_gz(&archive_path, &output, 1).await?;
        assert_eq!(fs::read(output.join("bin/tool"))?, b"tool");
        assert!(
            fs::symlink_metadata(output.join("bin/tool"))?
                .file_type()
                .is_symlink()
        );
        Ok(())
    }

    #[tokio::test]
    async fn tar_xz_extraction_accepts_regular_files() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.tar.xz");
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(
            &mut std::io::Cursor::new(tar_archive(tar::EntryType::Regular)),
            &mut compressed,
        )?;
        fs::write(&archive_path, compressed)?;

        extract_tar_xz(&archive_path, temp.path().join("out").as_path(), 1).await?;
        assert_eq!(fs::read(temp.path().join("out/bin/tool"))?, b"tool");
        Ok(())
    }

    #[test]
    fn archive_identity_reports_size_and_digest() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let path = temp.path().join("artifact.bin");
        fs::write(&path, b"abc")?;
        let (bytes, digest) = archive_identity(&path);
        assert_eq!(bytes, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[tokio::test]
    async fn decompression_failure_reports_the_archive_identity() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.tar.xz");
        fs::write(
            &archive_path,
            b"not an xz stream, but long enough to attempt decoding",
        )?;
        let error = extract_tar_xz(&archive_path, temp.path().join("out").as_path(), 1)
            .await
            .expect_err("garbage archive must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("Failed to decompress XZ archive"),
            "{message}"
        );
        assert!(message.contains("bytes="), "{message}");
        assert!(message.contains("sha256="), "{message}");
        assert!(message.contains("runtime.tar.xz"), "{message}");
        assert!(
            message.contains(
                "bytes=53 sha256=3ae02d12460688961d71ac07139d60958c636c8656d1b7f714809d49b4ae1116)"
            ),
            "{message}"
        );
        Ok(())
    }

    /// System-encoded fixtures exercise single and multi-block streams with
    /// no check, CRC64, and SHA-256 through the runtime extraction path.
    #[test]
    fn xz_stream_variants_decode_through_the_extraction_path() {
        let fixtures: [(&str, &[u8]); 5] = [
            (
                "single-block/crc64",
                include_bytes!("../../tests/data/xz-subset/single-block-crc64.tar.xz"),
            ),
            (
                "single-block/no-check",
                include_bytes!("../../tests/data/xz-subset/single-block-none.tar.xz"),
            ),
            (
                "multi-block/crc64",
                include_bytes!("../../tests/data/xz-subset/multi-block-crc64.tar.xz"),
            ),
            (
                "single-block/sha256",
                include_bytes!("../../tests/data/xz-subset/single-block-sha256.tar.xz"),
            ),
            (
                "multi-block/sha256",
                include_bytes!("../../tests/data/xz-subset/multi-block-sha256.tar.xz"),
            ),
        ];
        for (label, bytes) in fixtures {
            let temp = TempDir::new().expect("fixture directory");
            let archive_path = temp.path().join("variant.tar.xz");
            fs::write(&archive_path, bytes).expect("write fixture");
            let dest = temp.path().join("out");
            let select = |path: &Path| -> Result<Option<PathBuf>> { Ok(Some(path.to_path_buf())) };
            extract_component_tar_xz(&archive_path, &dest, MAX_DECOMPRESSED_BYTES, &select)
                .unwrap_or_else(|error| panic!("{label} failed to decode: {error:#}"));
            let mut names: Vec<String> = fs::read_dir(&dest)
                .expect("output directory")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            assert_eq!(names.len(), 3, "{label} extracted {names:?}");
            assert_eq!(names, ["file-1.txt", "file-2.txt", "file-3.txt"], "{label}");
            for (name, first, repeated) in [
                (
                    "file-1.txt",
                    "omg xz fixture file 1\n",
                    "repeated line for block splitting 1\n",
                ),
                (
                    "file-2.txt",
                    "omg xz fixture file 2\n",
                    "repeated line for block splitting 2\n",
                ),
                (
                    "file-3.txt",
                    "omg xz fixture file 3\n",
                    "repeated line for block splitting 3\n",
                ),
            ] {
                let expected = format!("{first}{}", repeated.repeat(400));
                assert_eq!(
                    fs::read(dest.join(name)).expect("extracted fixture"),
                    expected.as_bytes(),
                    "{label} {name}"
                );
            }
            assert!(
                names.iter().all(|name| name.starts_with("file-")),
                "{label} extracted unexpected names: {names:?}"
            );
        }
    }

    /// A corrupt SHA-256 check must fail before any tar entry is published.
    #[test]
    fn corrupt_xz_sha256_check_is_rejected_before_tar_extraction() {
        let mut bytes =
            include_bytes!("../../tests/data/xz-subset/single-block-sha256.tar.xz").to_vec();
        let check_byte = bytes.len() - 32;
        bytes[check_byte] ^= 1;
        let temp = TempDir::new().expect("fixture directory");
        let archive_path = temp.path().join("variant.tar.xz");
        fs::write(&archive_path, bytes).expect("write corrupt fixture");
        let dest = temp.path().join("out");
        let select = |path: &Path| -> Result<Option<PathBuf>> { Ok(Some(path.to_path_buf())) };
        let error = extract_component_tar_xz(&archive_path, &dest, MAX_DECOMPRESSED_BYTES, &select)
            .expect_err("corrupt SHA-256 check must not be admitted");
        let message = format!("{error:#}");
        assert!(message.contains("invalid block checksum"), "{message}");
        assert!(message.contains("variant.tar.xz"), "{message}");
        assert!(
            fs::read_dir(dest)
                .expect("output directory")
                .next()
                .is_none()
        );
    }

    #[test]
    fn concurrent_downloads_with_identical_names_keep_independent_contents() -> anyhow::Result<()> {
        let versions = TempDir::new()?;
        for filename in ["bun-linux-x64.zip", "deno-x86_64-unknown-linux-gnu.zip"] {
            let first = begin_download(versions.path())?;
            let second = begin_download(versions.path())?;
            let first_path = first.path().join(filename);
            let second_path = second.path().join(filename);
            fs::write(&first_path, b"verified first version")?;
            fs::write(&second_path, b"verified second version")?;

            assert_ne!(first_path, second_path);
            assert_eq!(fs::read(&first_path)?, b"verified first version");
            assert!(list_installed_versions(versions.path())?.is_empty());
            drop(first);
            assert!(!first_path.exists());
            assert_eq!(fs::read(&second_path)?, b"verified second version");
            drop(second);
            assert!(!second_path.exists());
        }
        assert_eq!(fs::read_dir(versions.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_download_removes_only_its_own_directory() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const BODY: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
        let versions = TempDir::new()?;
        let surviving = begin_download(versions.path())?;
        let survivor_path = surviving.path().join("runtime.zip");
        fs::write(&survivor_path, b"verified")?;
        for slow in [true, false] {
            let cancelled = begin_download(versions.path())?;
            let cancelled_path = cancelled.path().to_path_buf();
            let dest = cancelled_path.join("runtime.zip");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let (_release_completion, mut completion) = tokio::sync::oneshot::channel::<()>();
            let mut servers = tokio::task::JoinSet::new();
            servers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(header.len() < 4096, "fixture header too large");
                    header.push(socket.read_u8().await?);
                }
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                for (offset, byte) in BODY.iter().enumerate() {
                    if slow && offset == 32 {
                        (&mut completion).await?;
                    }
                    socket.write_all(&[*byte]).await?;
                    if slow {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
                Ok::<_, anyhow::Error>(())
            });
            let request_dest = dest.clone();
            let mut transfers = tokio::task::JoinSet::new();
            transfers.spawn(async move {
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .read_timeout(std::time::Duration::from_secs(5))
                    .build()?;
                let result = stream_runtime_download_to_temp::<Sha256, _, _>(
                    "fixture",
                    |_| async { Ok(client.get(&url).send().await?) },
                    &request_dest,
                )
                .await?;
                Ok::<_, anyhow::Error>((cancelled, result))
            });
            if slow {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    loop {
                        let mut positive = false;
                        for entry in fs::read_dir(&cancelled_path)? {
                            let bytes = fs::read(entry?.path())?;
                            if bytes.len() >= 4 {
                                assert!(bytes.len() <= 32);
                                assert_eq!(bytes, BODY[..bytes.len()]);
                                positive = true;
                            }
                        }
                        if positive {
                            break Ok::<_, anyhow::Error>(());
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("at least four body bytes must arrive before cancellation")?;
                assert!(!dest.exists());
                tokio::time::timeout(std::time::Duration::from_millis(200), transfers.join_next())
                    .await
                    .expect_err(
                        "progressing response with held completion must exceed the outer deadline",
                    );
                let files = fs::read_dir(&cancelled_path)?.collect::<std::io::Result<Vec<_>>>()?;
                assert_eq!(files.len(), 1);
                let prefix = fs::read(files[0].path())?;
                assert!(prefix.len() >= 4 && prefix.len() <= 32);
                assert_eq!(prefix, BODY[..prefix.len()]);
                transfers.abort_all();
                servers.abort_all();
                assert!(
                    transfers
                        .join_next()
                        .await
                        .unwrap()
                        .expect_err("task must be cancelled")
                        .is_cancelled()
                );
                assert!(!cancelled_path.exists());
                assert!(!dest.exists());
                assert!(
                    servers
                        .join_next()
                        .await
                        .unwrap()
                        .expect_err("fixture must be cancelled")
                        .is_cancelled()
                );
            } else {
                let (owner, (temporary, digest)) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), transfers.join_next())
                        .await
                        .expect("fast body must complete")
                        .expect("transfer task must exist")??;
                assert_eq!(fs::read(&temporary)?, BODY);
                assert_eq!(
                    digest,
                    "e5b38ac5aa22fee56fe7095e076e74c03ce60d2ea43b818d0f7b4252faf32e5a"
                );
                drop(temporary);
                assert_eq!(fs::read_dir(owner.path())?.count(), 0);
                drop(owner);
                servers.join_next().await.unwrap()??;
            }
            assert_eq!(fs::read(&survivor_path)?, b"verified");
        }
        Ok(())
    }

    #[test]
    fn staged_install_publishes_marker_on_success() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let versions_dir = temp.path().join("versions");
        let version_dir = versions_dir.join("1.0.0");

        let staging = begin_staged_install(&versions_dir)?;
        fs::write(staging.path().join("bin"), "binary")?;
        prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
        complete_staged_install(&staging, &version_dir, "1.0.0")?;

        assert!(version_dir.join("bin").is_file());
        assert_eq!(fs::read(version_dir.join("bin"))?, b"binary");
        assert_eq!(
            fs::read_to_string(version_dir.join(INSTALL_MARKER))?,
            "1.0.0\n"
        );
        assert_eq!(
            list_installed_versions(&versions_dir)?,
            vec!["1.0.0".to_string()]
        );
        Ok(())
    }

    #[test]
    fn interrupted_staged_install_leaves_no_version_or_staging_entry() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let versions_dir = temp.path().join("versions");
        let version_dir = versions_dir.join("1.0.0");

        let staging_path;
        {
            let staging = begin_staged_install(&versions_dir)?;
            staging_path = staging.path().to_path_buf();
            fs::write(staging.path().join("bin"), "partial")?;
            // Simulate an interrupted install: staging drops without publishing.
        }

        assert!(!staging_path.exists());
        assert_eq!(fs::read_dir(&versions_dir)?.count(), 0);
        assert!(!version_dir.exists());
        assert!(list_installed_versions(&versions_dir)?.is_empty());
        Ok(())
    }

    #[test]
    fn staged_install_refuses_to_clobber_an_existing_version() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let versions_dir = temp.path().join("versions");
        let version_dir = versions_dir.join("1.0.0");
        fs::create_dir_all(&version_dir)?;

        let staging = begin_staged_install(&versions_dir)?;
        prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
        let error = complete_staged_install(&staging, &version_dir, "1.0.0")
            .expect_err("must refuse to publish over an existing version");
        assert!(error.to_string().contains("if you own it, move it aside"));
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::EXIST)
        );
        assert!(version_dir.is_dir());
        assert!(fs::read_dir(&version_dir)?.next().is_none());
        assert!(staging.path().join(INSTALL_MARKER).is_file());
        Ok(())
    }

    #[test]
    fn staged_install_collision_preserves_a_completed_version_and_its_diagnostic() -> Result<()> {
        let temp = TempDir::new()?;
        let version = temp.path().join("1.0.0");
        fs::create_dir(&version)?;
        mark_test_runtime_complete(&version)?;
        fs::write(version.join("payload"), b"prior runtime bytes")?;
        let staging = begin_staged_install(temp.path())?;
        prepare_runtime_fixture(staging.path(), &version, "1.0.0")?;

        let error = complete_staged_install(&staging, &version, "1.0.0").unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "Failed to publish runtime installation at {}",
                version.display()
            )
        );
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::EXIST)
        );
        assert_eq!(fs::read(version.join("payload"))?, b"prior runtime bytes");
        assert!(is_valid_version_dir(&version));
        Ok(())
    }

    #[test]
    fn replace_staged_install_swaps_the_published_directory() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let versions_dir = temp.path().join("versions");
        let version_dir = versions_dir.join("1.0.0");
        fs::create_dir_all(&version_dir)?;
        fs::write(version_dir.join("bin"), "old")?;
        mark_test_runtime_complete(&version_dir)?;

        let staging = begin_staged_install(&versions_dir)?;
        fs::write(staging.path().join("bin"), "new")?;
        prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
        replace_staged_install(&staging, &version_dir, "1.0.0")?;

        assert_eq!(fs::read_to_string(staging.path().join("bin"))?, "old");
        assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "new");
        assert_eq!(
            fs::read_to_string(version_dir.join(INSTALL_MARKER))?,
            "1.0.0\n"
        );
        assert_eq!(
            list_installed_versions(&versions_dir)?,
            vec!["1.0.0".to_string()]
        );
        let retired_path = staging.path().to_path_buf();
        drop(staging);
        assert!(!retired_path.exists());
        assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "new");
        Ok(())
    }

    #[test]
    fn replace_staged_install_preserves_trees_when_exchange_fails() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let version_dir = temp.path().join("1.0.0");
        fs::create_dir(&version_dir)?;
        fs::write(version_dir.join("bin"), "old")?;
        mark_test_runtime_complete(&version_dir)?;
        let staging = begin_staged_install(&version_dir)?;
        fs::write(staging.path().join("bin"), "new")?;
        prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;

        replace_staged_install(&staging, &version_dir, "1.0.0")
            .expect_err("cannot exchange a directory with its descendant");

        assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "old");
        assert_eq!(fs::read_to_string(staging.path().join("bin"))?, "new");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn copy_regular_tree_rejects_symlinks() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let src = temp.path().join("src");
        let dest = temp.path().join("dest");
        fs::create_dir_all(src.join("nested/deeper"))?;
        fs::write(src.join("root.bin"), b"root\0payload")?;
        fs::write(src.join("nested/deeper/tool"), b"nested\xffpayload")?;
        copy_regular_tree(&src, &dest, false)?;
        assert_eq!(fs::read(dest.join("root.bin"))?, b"root\0payload");
        assert_eq!(
            fs::read(dest.join("nested/deeper/tool"))?,
            b"nested\xffpayload"
        );
        std::os::unix::fs::symlink("/tmp", src.join("link"))?;

        let error = copy_regular_tree(&src, &dest, false).expect_err("symlinks must be rejected");
        assert!(error.to_string().contains("symlink or special file"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zip_extraction_strips_special_permission_bits() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.zip");
        let file = File::create(&archive_path)?;
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default().external_attributes(0o106_755 << 16);
        archive.start_file("runtime/bin/tool", options)?;
        archive.write_all(b"tool")?;
        archive.finish()?;

        {
            let mut fixture = zip::ZipArchive::new(File::open(&archive_path)?)?;
            let archived_mode = fixture.by_index(0)?.external_attributes() >> 16;
            assert_eq!(
                archived_mode & 0o6000,
                0o6000,
                "fixture must contain setuid and setgid bits"
            );
        }

        let destination = temp.path().join("destination");
        extract_zip(&archive_path, &destination, 1).await?;
        assert_eq!(
            fs::read(destination.join("bin/tool"))?,
            b"tool",
            "ZIP extraction must preserve file contents"
        );
        let mode = fs::metadata(destination.join("bin/tool"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o7000, 0, "special mode bits must be stripped");
        assert_eq!(mode & 0o777, 0o755);
        Ok(())
    }

    #[tokio::test]
    async fn zip_extraction_reports_unsafe_entry_name() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.zip");
        let mut archive = zip::ZipWriter::new(File::create(&archive_path)?);
        archive.start_file("../outside-tool", zip::write::SimpleFileOptions::default())?;
        archive.write_all(b"must not extract")?;
        archive.finish()?;

        let destination = temp.path().join("destination");
        let error = extract_zip(&archive_path, &destination, 0)
            .await
            .expect_err("parent entry must be refused");
        assert_eq!(
            error.to_string(),
            "Unsafe path in runtime ZIP archive: ../outside-tool"
        );
        assert!(!temp.path().join("outside-tool").exists());
        Ok(())
    }

    #[tokio::test]
    async fn zip_extraction_reports_cp437_parent_entry_name() -> anyhow::Result<()> {
        let temp = TempDir::new()?;
        let archive_path = temp.path().join("runtime.zip");
        let mut archive = zip::ZipWriter::new(File::create(&archive_path)?);
        archive.start_file("../cafe", zip::write::SimpleFileOptions::default())?;
        archive.write_all(b"must not extract")?;
        archive.finish()?;

        let mut bytes = fs::read(&archive_path)?;
        let name_positions: Vec<_> = bytes
            .windows(b"../cafe".len())
            .enumerate()
            .filter_map(|(index, window)| (window == b"../cafe").then_some(index))
            .collect();
        assert_eq!(name_positions.len(), 2, "local and central ZIP names");
        for index in name_positions {
            bytes[index + 6] = 0x82;
        }
        fs::write(&archive_path, bytes)?;
        {
            let mut fixture = zip::ZipArchive::new(File::open(&archive_path)?)?;
            assert_eq!(fixture.len(), 1);
            let entry = fixture.by_index(0)?;
            assert_eq!(entry.name_raw(), b"../caf\x82");
            assert!(std::str::from_utf8(entry.name_raw()).is_err());
            assert_eq!(entry.name()?, "../café");
        }

        let destination = temp.path().join("destination");
        let error = extract_zip(&archive_path, &destination, 0)
            .await
            .expect_err("CP437 parent entry must be refused");
        assert_eq!(
            error.to_string(),
            "Unsafe path in runtime ZIP archive: ../café"
        );
        assert!(!temp.path().join("café").exists());
        assert_eq!(fs::read_dir(&destination)?.count(), 0);
        Ok(())
    }

    #[test]
    fn test_list_installed_versions_empty() {
        let temp = TempDir::new().unwrap();
        let versions = list_installed_versions(temp.path()).unwrap();
        assert!(versions.is_empty());
    }

    #[test]
    fn test_list_installed_versions() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("1.0.0")).unwrap();
        fs::create_dir(temp.path().join("2.0.0")).unwrap();
        fs::create_dir(temp.path().join("10.0.0")).unwrap();
        fs::create_dir(temp.path().join("current")).unwrap(); // Should be excluded
        for name in ["1.0.0", "2.0.0", "10.0.0", "current"] {
            mark_test_runtime_complete(&temp.path().join(name)).unwrap();
        }

        let versions = list_installed_versions(temp.path()).unwrap();
        assert_eq!(versions, ["10.0.0", "2.0.0", "1.0.0"]);
    }

    #[test]
    fn synthetic_test_runtime_is_not_installed_or_activatable() {
        let temp = TempDir::new().unwrap();
        let synthetic = temp.path().join("3.12.0");
        fs::create_dir(&synthetic).unwrap();
        mark_test_runtime_complete(&synthetic).unwrap();
        fs::write(synthetic.join(TEST_RUNTIME_MARKER), "synthetic\n").unwrap();

        assert!(list_installed_versions(temp.path()).unwrap().is_empty());
        let error = set_current_version(temp.path(), "3.12.0").unwrap_err();
        assert!(error.to_string().contains("valid directory"));
    }

    #[test]
    #[cfg(unix)]
    fn version_listing_and_activation_reject_symlinked_version_dirs() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("real")).unwrap();
        mark_test_runtime_complete(&temp.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", temp.path().join("1.0.0")).unwrap();
        fs::write(temp.path().join("2.0.0"), b"not a directory").unwrap();

        let versions = list_installed_versions(temp.path()).unwrap();
        assert_eq!(versions, vec!["real".to_string()]);

        let error = set_current_version(temp.path(), "1.0.0").unwrap_err();
        assert!(error.to_string().contains("valid directory"));
    }

    #[test]
    fn test_get_current_version_none() {
        let temp = TempDir::new().unwrap();
        assert!(get_current_version(temp.path()).is_none());
    }

    #[test]
    // macOS APFS enforces valid UTF-8 filenames and rejects `b"1.0.\xff"` with EILSEQ.
    #[cfg(target_os = "linux")]
    fn staging_and_non_utf8_versions_are_hidden_from_both_queries() -> anyhow::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let temp = TempDir::new()?;
        let current = temp.path().join("current");
        for name in [b".staging-123".as_slice(), b"1.0.\xff"] {
            let path = temp.path().join(std::ffi::OsStr::from_bytes(name));
            fs::create_dir(&path)?;
            fs::write(path.join(super::INSTALL_MARKER), b"1.0.0\n")?;
            std::os::unix::fs::symlink(path, &current)?;
            assert_eq!(get_current_version(temp.path()), None);
            assert!(list_installed_versions(temp.path())?.is_empty());
            fs::remove_file(&current)?;
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn current_version_rejects_missing_or_external_targets() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("1.0.0")).unwrap();
        let current = temp.path().join("current");
        mark_test_runtime_complete(&temp.path().join("1.0.0")).unwrap();

        std::os::unix::fs::symlink("missing", &current).unwrap();
        assert!(get_current_version(temp.path()).is_none());
        fs::remove_file(&current).unwrap();

        let outside_root = TempDir::new().unwrap();
        let outside = outside_root.path().join("1.0.0");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &current).unwrap();
        assert!(get_current_version(temp.path()).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn switching_current_version_replaces_the_existing_link() {
        let temp = TempDir::new().unwrap();
        let first_version = temp.path().join("1.0.0");
        let second_version = temp.path().join("2.0.0");
        fs::create_dir(&first_version).unwrap();
        fs::create_dir(&second_version).unwrap();

        prepare_runtime_fixture(&first_version, &first_version, "1.0.0").unwrap();
        prepare_runtime_fixture(&second_version, &second_version, "2.0.0").unwrap();

        set_current_version(temp.path(), "1.0.0").unwrap();
        set_current_version(temp.path(), "2.0.0").unwrap();

        assert_eq!(
            fs::read_link(temp.path().join("current")).unwrap(),
            second_version
        );
        assert_eq!(get_current_version(temp.path()), Some("2.0.0".to_string()));
        assert!(first_version.is_dir());
    }

    #[test]
    #[cfg(unix)]
    fn missing_version_preserves_the_current_link() {
        let temp = TempDir::new().unwrap();
        let installed_version = temp.path().join("1.0.0");
        fs::create_dir(&installed_version).unwrap();
        prepare_runtime_fixture(&installed_version, &installed_version, "1.0.0").unwrap();
        set_current_version(temp.path(), "1.0.0").unwrap();

        let error = set_current_version(temp.path(), "2.0.0").unwrap_err();

        assert!(error.to_string().contains("is not installed"));
        assert_eq!(
            fs::read_link(temp.path().join("current")).unwrap(),
            installed_version
        );
    }

    #[test]
    #[cfg(unix)]
    fn activation_refuses_to_replace_a_regular_file() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("1.0.0")).unwrap();
        let current_path = temp.path().join("current");
        fs::write(&current_path, "sentinel").unwrap();
        let version = temp.path().join("1.0.0");
        prepare_runtime_fixture(&version, &version, "1.0.0").unwrap();

        let error = set_current_version(temp.path(), "1.0.0").unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Refusing to replace non-symlink")
        );
        assert_eq!(fs::read_to_string(current_path).unwrap(), "sentinel");
    }

    #[test]
    fn set_current_version_rejects_missing_versions() {
        let temp = TempDir::new().unwrap();
        let error = set_current_version(temp.path(), "1.0.0").unwrap_err();
        assert!(error.to_string().contains("is not installed"));
    }

    #[cfg(unix)]
    #[test]
    fn activation_without_advisory_authority_preserves_current_link() -> Result<()> {
        let root = TempDir::new()?;
        let versions = root.path().join("versions/node");
        let previous = versions.join("20.0.0");
        let candidate = versions.join("24.22.3");
        fs::create_dir_all(previous.join("bin"))?;
        fs::create_dir_all(candidate.join("bin"))?;
        fs::write(candidate.join("bin/node"), b"unreviewed executable bytes")?;
        mark_test_runtime_complete(&candidate)?;
        std::os::unix::fs::symlink(&previous, versions.join("current"))?;
        let error = set_current_version(&versions, "24.22.3")
            .expect_err("an installation without advisory authority must not become active");
        assert!(format!("{error:#}").to_lowercase().contains("advisory"));
        assert_eq!(fs::read_link(versions.join("current"))?, previous);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn runtime_path_rejects_a_missing_bin_directory() {
        let temp = tempfile::tempdir().unwrap();
        let version = temp.path().join("20.11.1");
        fs::create_dir(&version).unwrap();
        mark_test_runtime_complete(&version).unwrap();

        assert!(!is_trusted_runtime_dir_chain(
            &version.join("bin"),
            temp.path()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_path_rejects_group_writable_directories() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).unwrap();

        assert!(!is_trusted_runtime_dir_chain(&bin, temp.path()));
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_trusted_runtime_dir_chain(&bin, temp.path()));

        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            !is_trusted_runtime_dir_chain(&bin, temp.path()),
            "a writable ancestor must invalidate the runtime path"
        );
    }

    #[test]
    fn activate_version_requires_a_regular_expected_binary() {
        let temp = TempDir::new().unwrap();
        let version_dir = temp.path().join("1.0.0");
        fs::create_dir_all(version_dir.join("bin")).unwrap();

        let missing = activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("Missing required runtime binary")
        );
        assert!(!temp.path().join("current").exists());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("elsewhere", version_dir.join("bin/node")).unwrap();
            let linked = activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap_err();
            assert!(linked.to_string().contains("regular file"));
            assert!(!temp.path().join("current").exists());
            fs::remove_file(version_dir.join("bin/node")).unwrap();
        }

        fs::write(version_dir.join("bin/node"), b"node").unwrap();
        prepare_runtime_fixture(&version_dir, &version_dir, "1.0.0").unwrap();
        activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(temp.path().join("current")).unwrap(),
            version_dir
        );
    }

    #[cfg(unix)]
    #[test]
    fn linked_runtime_binary_must_resolve_inside_the_version_directory() {
        let temp = TempDir::new().unwrap();
        let version_dir = temp.path().join("3.12.0");
        fs::create_dir_all(version_dir.join("bin")).unwrap();
        fs::write(version_dir.join("bin/python3.12"), b"python").unwrap();
        std::os::unix::fs::symlink("python3.12", version_dir.join("bin/python3")).unwrap();
        prepare_runtime_fixture(&version_dir, &version_dir, "3.12.0").unwrap();

        activate_version_with_linked_binary(temp.path(), "3.12.0", Path::new("bin/python3"))
            .expect("an internal vendor symlink is safe");
        assert_eq!(
            fs::read_link(temp.path().join("current")).unwrap(),
            version_dir
        );

        fs::remove_file(temp.path().join("current")).unwrap();
        fs::remove_file(temp.path().join("3.12.0/bin/python3")).unwrap();
        let outside = temp.path().join("outside-python");
        fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, temp.path().join("3.12.0/bin/python3")).unwrap();

        let error =
            activate_version_with_linked_binary(temp.path(), "3.12.0", Path::new("bin/python3"))
                .expect_err("a vendor link may not escape the version directory");
        assert!(
            error.to_string().contains("escapes version directory"),
            "{error}"
        );
        assert!(!temp.path().join("current").exists());
    }

    #[test]
    #[cfg(not(unix))]
    fn activation_fails_explicitly_on_unsupported_platforms() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("1.0.0")).unwrap();

        let error = set_current_version(temp.path(), "1.0.0").unwrap_err();

        assert!(error.to_string().contains("unsupported on this platform"));
        assert!(!temp.path().join("current").exists());
    }

    /// Build a gzip bomb: `expanded` bytes of zeros compress to a few KiB.
    fn gzip_bomb(expanded: usize) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Read as _;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        std::io::copy(
            &mut std::io::repeat(0u8).take(expanded as u64),
            &mut encoder,
        )
        .unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn budgeted_reader_aborts_a_decompression_bomb_during_streaming() {
        let mut legal = BudgetedReader::new(std::io::Cursor::new(b"safe-payload"), 12);
        let mut payload = Vec::new();
        assert_eq!(
            legal
                .read_to_end(&mut payload)
                .expect("payload fits exactly"),
            12
        );
        assert_eq!(payload, b"safe-payload");
        let bomb = gzip_bomb(64 * 1024 * 1024); // 64 MiB of zeros compresses to ~60 KiB
        let decoder = flate2::read::GzDecoder::new(bomb.as_slice());
        let mut reader = BudgetedReader::new(decoder, 1024 * 1024); // 1 MiB budget

        let mut sink = Vec::new();
        let error = reader
            .read_to_end(&mut sink)
            .expect_err("budget must abort the stream");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains("configured limit of 1048576 bytes")
        );
        // Allocation stopped at the budget instead of expanding to 64 MiB.
        assert!(sink.len() <= 1024 * 1024 + 64 * 1024);
    }

    #[test]
    fn budgeted_reader_caps_inner_reads_on_read_to_end_and_read_to_string() {
        struct CountingReader {
            byte: u8,
            total: usize,
            max_chunk: usize,
            emitted: usize,
        }

        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(self.max_chunk).min(self.total - self.emitted);
                buf[..n].fill(self.byte);
                self.emitted += n;
                Ok(n)
            }
        }

        let mut reader = BudgetedReader::new(
            CountingReader {
                byte: b'x',
                total: 1024 * 1024,
                max_chunk: usize::MAX,
                emitted: 0,
            },
            100,
        );
        let mut bytes = Vec::with_capacity(65_536);
        let err = reader
            .read_to_end(&mut bytes)
            .expect_err("read_to_end must reject excess output");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(bytes.len() <= 100);
        assert_eq!(reader.inner.emitted, 101);

        let mut chunked = BudgetedReader::new(
            CountingReader {
                byte: b'c',
                total: 1024 * 1024,
                max_chunk: 40,
                emitted: 0,
            },
            100,
        );
        let mut chunked_bytes = Vec::with_capacity(65_536);
        let err = chunked
            .read_to_end(&mut chunked_bytes)
            .expect_err("chunked read_to_end must reject excess output");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(chunked_bytes.len(), 80);
        assert_eq!(chunked.inner.emitted, 101);

        let mut string_reader = BudgetedReader::new(
            CountingReader {
                byte: b'a',
                total: 1024 * 1024,
                max_chunk: usize::MAX,
                emitted: 0,
            },
            64,
        );
        let mut text = String::with_capacity(4096);
        let err = string_reader
            .read_to_string(&mut text)
            .expect_err("read_to_string must reject excess output");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(text.len() <= 64);
        assert_eq!(string_reader.inner.emitted, 65);

        let mut exact_string = BudgetedReader::new(
            CountingReader {
                byte: b'z',
                total: 64,
                max_chunk: 25,
                emitted: 0,
            },
            64,
        );
        let mut exact_text = String::with_capacity(4096);
        assert_eq!(exact_string.read_to_string(&mut exact_text).unwrap(), 64);
        assert_eq!(exact_text.len(), 64);
        assert_eq!(exact_string.inner.emitted, 64);
    }

    #[test]
    fn file_gzip_budget_refuses_excess_and_preserves_exact_limit() -> anyhow::Result<()> {
        let owner = TempDir::new()?;
        let archive = owner.path().join("bounded.gz");
        fs::write(&archive, gzip_bomb(4096))?;
        for budget in [4095, 4096] {
            let decoder = flate2::read::GzDecoder::new(File::open(&archive)?);
            let mut reader = BudgetedReader::new(decoder, budget);
            let mut output = Vec::new();
            let result = reader.read_to_end(&mut output);
            if budget == 4096 {
                assert_eq!(result?, 4096);
                assert_eq!(output, vec![0; 4096]);
            } else {
                let error = result.expect_err("File-backed gzip must reject the first excess byte");
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("configured limit of 4095 bytes"));
                assert!(output.len() <= usize::try_from(budget)?);
            }
        }
        Ok(())
    }

    #[test]
    fn file_zstd_budget_refuses_excess_and_preserves_exact_limit() -> anyhow::Result<()> {
        let owner = TempDir::new()?;
        let archive = owner.path().join("bounded.zst");
        let payload = vec![b'z'; 4096];
        fs::write(&archive, zstd::stream::encode_all(payload.as_slice(), 1)?)?;
        for budget in [4095, 4096] {
            let decoder = ruzstd::decoding::StreamingDecoder::new(File::open(&archive)?)
                .expect("owned tiny Zstd fixture must decode");
            let mut reader = BudgetedReader::new(decoder, budget);
            let mut output = Vec::new();
            let result = reader.read_to_end(&mut output);
            if budget == 4096 {
                assert_eq!(result?, 4096);
                assert_eq!(output, payload);
            } else {
                let error = result.expect_err("File-backed Zstd must reject the first excess byte");
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("configured limit of 4095 bytes"));
                assert!(output.len() <= usize::try_from(budget)?);
            }
        }
        Ok(())
    }

    #[test]
    fn budgeted_writer_stops_before_exceeding_cumulative_budget() {
        {
            let mut remaining = 16;
            let mut output = Vec::new();
            let first = copy_with_budget(
                &mut std::io::Cursor::new(b"archive-"),
                &mut output,
                &mut remaining,
                16,
            )
            .expect("first payload fits the shared budget");
            let second = copy_with_budget(
                &mut std::io::Cursor::new(b"payload!"),
                &mut output,
                &mut remaining,
                16,
            )
            .expect("second payload fits the remaining budget exactly");
            assert_eq!((first, second, remaining), (8, 8, 0));
            assert_eq!(output, b"archive-payload!");
            let error = copy_with_budget(
                &mut std::io::Cursor::new(b"x"),
                &mut output,
                &mut remaining,
                16,
            )
            .expect_err("a later copy must share the exhausted budget");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                error
                    .to_string()
                    .contains("decompressed archive exceeds the 16 byte limit")
            );
            assert_eq!(output, b"archive-payload!");
        }
        let mut remaining = 16;
        let mut output = Vec::new();
        let error = copy_with_budget(
            &mut std::io::Cursor::new(vec![0_u8; 17]),
            &mut output,
            &mut remaining,
            16,
        )
        .expect_err("budget must abort before writing excess bytes");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains("decompressed archive exceeds the 16 byte limit")
        );
        assert!(output.len() <= 16);
    }

    #[test]
    fn budgeted_writer_rejects_excess_without_growing_output() {
        let mut sink = BudgetedWriter::new(Vec::new(), 16);

        let ok = sink.write(b"payload123").unwrap();
        let cumulative = sink
            .write(b"1234567")
            .expect_err("a write must fit the remaining budget");
        assert_eq!(cumulative.kind(), std::io::ErrorKind::InvalidData);
        let error = sink.write(&[0u8; 32]).expect_err("budget must abort");

        assert_eq!(ok, 10);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        sink.flush().expect("flush succeeds");
        let payload = sink.into_inner();
        assert_eq!(payload.len(), 10);
        assert_eq!(payload, b"payload123");
    }
}

const MAX_ARCHIVE_ENTRIES: usize = 250_000;
#[derive(Default)]
struct ArchiveEntryBudget {
    entries: usize,
    path_bytes: usize,
}
impl ArchiveEntryBudget {
    fn charge(&mut self, path: &Path) -> Result<()> {
        self.entries += 1;
        self.path_bytes = self
            .path_bytes
            .checked_add(path.as_os_str().len())
            .context("Archive path budget overflow")?;
        anyhow::ensure!(
            self.entries <= MAX_ARCHIVE_ENTRIES
                && path.components().count() <= 64
                && self.path_bytes <= 32 * 1024 * 1024,
            "Archive exceeds entry count, depth, or pathname budget"
        );
        Ok(())
    }
}
#[cfg(test)]
mod entry_budget_tests {
    use super::*;
    #[tokio::test]
    async fn empty_tar_entry_flood_is_rejected_even_when_selection_skips_everything() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let archive_path = directory.path().join("empty-flood.tar.gz");
        let encoder = flate2::write::GzEncoder::new(
            File::create(&archive_path)?,
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(encoder);
        for _ in 0..=MAX_ARCHIVE_ENTRIES {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(&mut header, "runtime/empty", std::io::empty())?;
        }
        builder.into_inner()?.finish()?;
        let decoder = flate2::read::GzDecoder::new(File::open(&archive_path)?);
        let mut archive = tar::Archive::new(decoder);
        let output = directory.path().join("out");
        let error = extract_tar_entries(
            &mut archive,
            &output,
            &|_| Ok(None),
            &extract_task(&archive_path),
        )
        .unwrap_err();
        assert!(error.to_string().contains("entry count"), "{error}");
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn empty_entries_and_deep_paths_are_bounded() {
        let mut budget = ArchiveEntryBudget {
            entries: MAX_ARCHIVE_ENTRIES,
            path_bytes: 0,
        };
        assert!(budget.charge(Path::new("empty")).is_err());
        let deep = std::iter::repeat_n("x", 65).collect::<Vec<_>>().join("/");
        assert!(
            ArchiveEntryBudget::default()
                .charge(Path::new(&deep))
                .is_err()
        );
        assert!(
            ArchiveEntryBudget::default()
                .charge(Path::new("runtime/bin/node"))
                .is_ok()
        );
        let mut pathname_budget = ArchiveEntryBudget {
            entries: 0,
            path_bytes: 32 * 1024 * 1024 - 3,
        };
        assert!(pathname_budget.charge(Path::new("abc")).is_ok());
        assert!(pathname_budget.charge(Path::new("d")).is_err());
    }

    #[tokio::test]
    async fn extract_zip_handles_dirs_stripped_entries_and_rejects_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("out");

        let ok_zip = dir.path().join("ok.zip");
        {
            let mut archive = zip::ZipWriter::new(File::create(&ok_zip)?);
            let opts = zip::write::SimpleFileOptions::default();
            archive.add_directory("top/sub/", opts)?;
            archive.start_file("top-only", opts)?;
            archive.write_all(b"skipped")?;
            archive.start_file("top/sub/file.txt", opts)?;
            archive.write_all(b"ok")?;
            archive.finish()?;
        }
        extract_zip(&ok_zip, &dest, 1).await?;
        assert!(dest.join("sub").is_dir());
        assert_eq!(fs::read(dest.join("sub/file.txt"))?, b"ok");
        assert!(!dest.join("top-only").exists());

        let sym_zip = dir.path().join("sym.zip");
        {
            let mut archive = zip::ZipWriter::new(File::create(&sym_zip)?);
            let sym_opts =
                zip::write::SimpleFileOptions::default().external_attributes(0o120_777 << 16);
            archive.start_file("link", sym_opts)?;
            archive.write_all(b"/etc/passwd")?;
            archive.finish()?;
        }
        assert!(extract_zip(&sym_zip, &dest, 0).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn extract_tar_gz_staged_transfers_ownership_and_cleans_up_on_cancel() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let archive_path = versions.path().join("sample.tar.gz");
        {
            let file = File::create(&archive_path)?;
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut tar = tar::Builder::new(encoder);
            let payload = b"hello staged runtime";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, "pkg/bin/tool", &payload[..])?;
            tar.into_inner()?.finish()?;
        }

        // Normal path returns the owned staging directory intact.
        let staging = begin_staged_install(versions.path())?;
        let staging = extract_tar_gz_staged(&archive_path, staging, 1).await?;
        assert_eq!(
            fs::read(staging.path().join("bin/tool"))?,
            b"hello staged runtime"
        );
        drop(staging);

        // Owned-staging zip extraction supports both root and relative subdir targets.
        let zip_path = versions.path().join("sample.zip");
        {
            let mut archive = zip::ZipWriter::new(File::create(&zip_path)?);
            let opts = zip::write::SimpleFileOptions::default();
            archive.start_file("tool", opts)?;
            archive.write_all(b"zip-tool")?;
            archive.finish()?;
        }
        let staging = begin_staged_install(versions.path())?;
        let staging = extract_zip_staged(&zip_path, staging, None, 0).await?;
        assert_eq!(fs::read(staging.path().join("tool"))?, b"zip-tool");
        drop(staging);
        let staging = begin_staged_install(versions.path())?;
        let staging = extract_zip_staged(&zip_path, staging, Some(Path::new("bin")), 0).await?;
        assert_eq!(fs::read(staging.path().join("bin/tool"))?, b"zip-tool");
        drop(staging);
        // Cancelled future transfers TempDir ownership to spawn_blocking so
        // cleanup happens cleanly after the blocking task exits with no orphan.
        let staging = begin_staged_install(versions.path())?;
        let staged_path = staging.path().to_path_buf();
        let _ = tokio::time::timeout(
            std::time::Duration::from_nanos(1),
            extract_tar_gz_staged(&archive_path, staging, 1),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!staged_path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn stream_runtime_download_enforces_overall_deadline_on_trickle() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("slow.tar.xz");

        let pending_request = |_resume| std::future::pending::<Result<reqwest::Response>>();
        let zero_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
            "127.0.0.1",
            pending_request,
            &dest,
            std::time::Duration::from_secs(30),
            0,
            std::time::Duration::ZERO,
        )
        .await
        .expect_err("zero overall budget must fail immediately");
        assert!(zero_err.to_string().contains("overall deadline"));

        let connect_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
            "127.0.0.1",
            pending_request,
            &dest,
            std::time::Duration::from_secs(30),
            0,
            std::time::Duration::from_millis(20),
        )
        .await
        .expect_err("slow connect must fail on overall deadline");
        assert!(connect_err.to_string().contains("overall deadline"));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            loop {
                let mut stream = tokio::select! {
                    _ = &mut done_rx => break,
                    accepted = listener.accept() => accepted.expect("accept trickle client").0,
                };
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf).await;
                let headers =
                    "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(headers.as_bytes()).await;
                for _ in 0..8 {
                    let _ = stream.write_all(&[b'x'; 16]).await;
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                }
            }
        });

        let client = reqwest::Client::new();
        let url = format!("http://{address}/slow.tar.xz");
        let error = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
            "127.0.0.1",
            |_resume| {
                let client = client.clone();
                let url = url.clone();
                async move { client.get(url).send().await.map_err(Into::into) }
            },
            &dest,
            std::time::Duration::from_secs(30),
            0,
            std::time::Duration::from_millis(200),
        )
        .await
        .expect_err("trickling artifact must fail once overall deadline expires");
        assert!(error.to_string().contains("overall deadline"));

        let stall_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
            "127.0.0.1",
            |_resume| {
                let client = client.clone();
                let url = url.clone();
                async move { client.get(url).send().await.map_err(Into::into) }
            },
            &dest,
            std::time::Duration::from_millis(25),
            2048,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect_err("sustained low-speed trickle must fail on final attempt");
        let _ = done_tx.send(());
        let _ = server.await;
        assert!(
            stall_err
                .to_string()
                .contains("stalled below minimum throughput")
        );
        Ok(())
    }

    #[test]
    fn os_release_field_parses_quoted_unquoted_and_commented_entries() {
        let content = "\
# ID=ignored
NAME=\"Ubuntu\"
ID=ubuntu
VERSION_ID='24.04'
ID_LIKE=\"debian\"
";
        assert_eq!(os_release_field(content, "ID"), "ubuntu");
        assert_eq!(os_release_field(content, "VERSION_ID"), "24.04");
        assert_eq!(os_release_field(content, "ID_LIKE"), "debian");
        assert_eq!(os_release_field(content, "MISSING"), "");
    }

    #[test]
    fn is_strong_etag_enforces_rfc9110_etagc() {
        use reqwest::header::HeaderValue;
        for valid in [
            "\"abc\"",
            "\"\"",
            "\"v1-!#$%&'()*+,-./09:;=?@AZ[]^_`az{|}~\"",
        ] {
            assert!(
                is_strong_etag(&HeaderValue::from_str(valid).unwrap()),
                "expected strong ETag: {valid}"
            );
        }
        for invalid in [
            "W/\"weak\"",
            "\"has space\"",
            "\"inner\"quote\"",
            "unquoted",
            "\"",
            "",
        ] {
            assert!(
                !is_strong_etag(&HeaderValue::from_str(invalid).unwrap()),
                "expected rejection for invalid strong ETag: {invalid}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tar_extraction_strips_special_mode_bits() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let archive_path = dir.path().join("special-modes.tar.gz");
        {
            let file = File::create(&archive_path)?;
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut tar = tar::Builder::new(encoder);
            for (name, mode) in [
                ("pkg/bin/suid", 0o4755),
                ("pkg/bin/sgid", 0o2755),
                ("pkg/bin/sticky", 0o1755),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(4);
                header.set_mode(mode);
                header.set_cksum();
                tar.append_data(&mut header, name, &b"data"[..])?;
            }
            tar.into_inner()?.finish()?;
        }

        let staging = begin_staged_install(dir.path())?;
        let staging = extract_tar_gz_staged(&archive_path, staging, 1).await?;
        for rel in ["bin/suid", "bin/sgid", "bin/sticky"] {
            let mode = fs::symlink_metadata(staging.path().join(rel))?
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o7000,
                0,
                "special mode bits must be stripped for {rel}: {mode:#o}"
            );
        }
        Ok(())
    }

    #[test]
    fn pathdiff_relative_computes_relative_paths_and_rejects_mismatched_roots() -> Result<()> {
        assert_eq!(
            pathdiff_relative(Path::new("/stage/bin"), Path::new("/stage/sub/tool"))?,
            PathBuf::from("../sub/tool")
        );
        assert_eq!(
            pathdiff_relative(Path::new("./stage/bin"), Path::new("./stage/sub/tool"))?,
            PathBuf::from("../sub/tool")
        );
        assert_eq!(
            pathdiff_relative(Path::new("/stage/bin"), Path::new("/stage/bin"))?,
            PathBuf::from(".")
        );
        assert!(pathdiff_relative(Path::new("/abs"), Path::new("rel")).is_err());
        assert!(pathdiff_relative(Path::new("/a/../b"), Path::new("/b/c")).is_err());
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn validate_pinned_https_url_enforces_origin_prefix_and_test_loopback() {
        let parsed = validate_pinned_https_url(
            "https://example.org/dist/tool.tar.gz",
            "example.org",
            Some("/dist/"),
            false,
            "Test artifact",
        )
        .expect("valid pinned URL");
        assert_eq!(parsed.as_str(), "https://example.org/dist/tool.tar.gz");
        assert!(
            validate_pinned_https_url(
                "https://example.org/any/path",
                "example.org",
                None,
                false,
                "Test artifact",
            )
            .is_ok()
        );

        for bad in [
            "not a url",
            "http://example.org/dist/tool.tar.gz",
            "https://other.org/dist/tool.tar.gz",
            "https://example.org:8443/dist/tool.tar.gz",
            "https://user@example.org/dist/tool.tar.gz",
            "https://user:pass@example.org/dist/tool.tar.gz",
            "https://example.org/dist/tool.tar.gz?token=1",
            "https://example.org/dist/tool.tar.gz#frag",
            "https://example.org/other/tool.tar.gz",
        ] {
            assert!(
                validate_pinned_https_url(bad, "example.org", Some("/dist/"), false, "Test")
                    .is_err(),
                "must reject {bad}"
            );
        }

        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            for loopback in [
                "http://localhost:8080/dist/tool.tar.gz",
                "http://127.0.0.1:8080/dist/tool.tar.gz",
                "http://[::1]:8080/dist/tool.tar.gz",
            ] {
                assert!(
                    validate_pinned_https_url(
                        loopback,
                        "example.org",
                        Some("/dist/"),
                        true,
                        "Test",
                    )
                    .is_ok(),
                    "test mode should allow loopback {loopback}"
                );
            }
            assert!(
                validate_pinned_https_url(
                    "http://192.168.1.5:8080/dist/tool.tar.gz",
                    "example.org",
                    Some("/dist/"),
                    true,
                    "Test",
                )
                .is_err()
            );
            assert!(
                validate_pinned_https_url(
                    "http://localhost:8080/dist/tool.tar.gz?q=1",
                    "example.org",
                    Some("/dist/"),
                    true,
                    "Test",
                )
                .is_err()
            );
        });
    }

    #[test]
    fn ensure_github_asset_url_pins_repo_tag_and_asset() {
        assert!(
            ensure_github_asset_url(
                "https://github.com/denoland/deno/releases/download/v2.3.4/deno.zip",
                "denoland/deno",
                "v2.3.4",
                "deno.zip"
            )
            .is_ok()
        );
        assert!(
            ensure_github_asset_url(
                "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/jdk.tar.gz",
                "adoptium/temurin21-binaries",
                "jdk-21.0.13.1+2",
                "jdk.tar.gz"
            )
            .is_ok()
        );
        assert!(
            ensure_github_asset_url(
                "https://github.com/evil/deno/releases/download/v2.3.4/deno.zip",
                "denoland/deno",
                "v2.3.4",
                "deno.zip"
            )
            .is_err()
        );
        assert!(
            ensure_github_asset_url(
                "https://github.com/denoland/deno/releases/download/v2.3.4/deno.zip?token=x",
                "denoland/deno",
                "v2.3.4",
                "deno.zip"
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn find_staged_binary_ignores_symlinks_and_picks_shallowest_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("outside-bin");
        fs::write(&outside, b"outside")?;
        let root = dir.path().join("stage");
        fs::create_dir_all(root.join("a/b"))?;
        std::os::unix::fs::symlink(&outside, root.join("tool"))?;
        fs::write(root.join("a/b/tool"), b"deep")?;
        fs::write(root.join("a/tool"), b"shallow")?;
        assert_eq!(
            find_staged_binary(&root, "tool")?,
            Some(root.join("a/tool"))
        );
        assert_eq!(find_staged_binary(&root, "missing")?, None);
        assert!(find_staged_binary(&root, "../tool").is_err());
        assert!(find_staged_binary(&outside, "tool").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_version_cleans_security_state_and_preserves_lock_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let versions = dir.path().join("versions/node");
        let version_dir = versions.join("20.0.0");
        fs::create_dir_all(version_dir.join("bin"))?;
        fs::write(version_dir.join("bin/node"), b"node")?;
        crate::runtimes::security::fixture_prepare("node", "20.0.0", &version_dir, &version_dir)?;

        let security_dir = versions.join(".security");
        assert_eq!(fs::read_dir(&security_dir)?.count(), 2);

        uninstall_version(&versions, "20.0.0")?;
        assert!(!version_dir.exists());
        assert_eq!(
            fs::read_dir(&security_dir)?.count(),
            0,
            "identity and admission receipts must be cleaned up after uninstall"
        );
        assert!(
            versions.join(".mutation.lock").exists(),
            "flock(2) lock files must never be unlinked"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reap_stale_staging_dirs_reaps_only_aged_staging_and_preserves_locks_and_fresh() -> Result<()>
    {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir()?;
        let versions = dir.path().join("versions/node");
        fs::create_dir_all(versions.join(".security"))?;
        fs::create_dir_all(versions.join("22.0.0"))?;
        symlink("22.0.0", versions.join("current"))?;

        // Create aged staging dirs across all 3 allowed prefixes.
        let stale_dl = versions.join(".download-stale");
        let stale_inst = versions.join(".install-stale");
        let stale_comp = versions.join(".rust-component-stale");
        for stale in [&stale_dl, &stale_inst, &stale_comp] {
            fs::create_dir_all(stale)?;
            fs::write(stale.join("partial"), b"bytes")?;
            let old = std::time::SystemTime::now() - std::time::Duration::from_hours(1);
            File::open(stale)?.set_modified(old)?;
        }

        // Symlink disguised as a staging dir must never be removed or followed.
        let outside = dir.path().join("outside-target");
        fs::create_dir_all(&outside)?;
        let sym_staging = versions.join(".download-symlink");
        symlink(&outside, &sym_staging)?;

        // Fresh staging dir and lock files must remain untouched.
        let fresh_inst = versions.join(".install-fresh");
        fs::create_dir_all(&fresh_inst)?;
        let install_lock = versions.join(".install-22.0.0.lock");
        fs::write(&install_lock, b"")?;

        let reaped = reap_stale_staging_dirs(&versions, std::time::Duration::from_mins(10))?;
        assert_eq!(reaped, 3);
        assert!(!stale_dl.exists());
        assert!(!stale_inst.exists());
        assert!(!stale_comp.exists());
        assert!(fresh_inst.is_dir(), "fresh staging dir must remain");
        assert!(
            sym_staging.is_symlink() && outside.is_dir(),
            "symlinked staging entry and its target must remain untouched"
        );
        assert!(
            install_lock.is_file() && versions.join(".mutation.lock").is_file(),
            "flock(2) lock files must never be unlinked"
        );
        assert!(versions.join(".security").is_dir());
        assert!(versions.join("22.0.0").is_dir());
        assert!(versions.join("current").is_symlink());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zip_extraction_strips_special_and_group_world_write_bits() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("suid-writable.zip");
        {
            let mut archive = zip::ZipWriter::new(File::create(&zip_path)?);
            let opts =
                zip::write::SimpleFileOptions::default().external_attributes(0o104_777 << 16);
            archive.start_file("tool", opts)?;
            archive.write_all(b"#!/bin/sh\n")?;
            archive.finish()?;
        }
        let staging = begin_staged_install(dir.path())?;
        let staging = extract_zip_staged(&zip_path, staging, None, 0).await?;
        let mode = fs::symlink_metadata(staging.path().join("tool"))?
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o7777,
            0o755,
            "ZIP extraction must strip suid/sgid/sticky and group/world-write bits: {mode:#o}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_world_writable_ancestor_outside_home_is_rejected() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let parent = dir.path().join("world-writable");
        let bin = parent.join("bin");
        fs::create_dir_all(&bin)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777))?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
        assert!(
            !is_trusted_runtime_bin_dir(&bin),
            "0o755 bin dir inside 0o777 parent outside data_dir and $HOME must be rejected"
        );
        // Symlinked leaf and regular file are rejected by `is_trusted_runtime_dir_chain`.
        let sym_leaf = dir.path().join("sym-bin");
        std::os::unix::fs::symlink(&bin, &sym_leaf)?;
        assert!(!is_trusted_runtime_dir_chain(&sym_leaf, dir.path()));
        let regular_file = dir.path().join("not-a-dir");
        fs::write(&regular_file, b"x")?;
        assert!(!is_trusted_runtime_dir_chain(&regular_file, dir.path()));
        // Exercise root-owned strict-ancestor symlink traversal (`/lib -> usr/lib` on Linux).
        #[cfg(target_os = "linux")]
        {
            assert!(is_trusted_runtime_dir_chain(
                Path::new("/lib/systemd"),
                Path::new("/lib")
            ));
            assert!(is_trusted_runtime_dir_chain(
                Path::new("/lib/systemd"),
                Path::new("/")
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn create_archive_links_validates_hard_links_and_parent_boundaries() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir()?;
        let root = dir.path().join("extract");
        fs::create_dir_all(root.join("bin"))?;
        fs::write(root.join("bin/real"), b"payload")?;

        // Valid internal hard link succeeds.
        create_archive_links(
            vec![PendingArchiveLink::Hard {
                path: root.join("bin/hard"),
                target: root.join("bin/real"),
            }],
            &root,
        )
        .expect("internal hard link");
        assert_eq!(fs::read(root.join("bin/hard"))?, b"payload");

        // Duplicate destination fails hard_link and symlink creation cleanly.
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Hard {
                    path: root.join("bin/hard"),
                    target: root.join("bin/real"),
                }],
                &root,
            )
            .is_err()
        );
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Symbolic {
                    path: root.join("bin/hard"),
                    target: PathBuf::from("real"),
                }],
                &root,
            )
            .is_err()
        );

        // Missing parents fail canonicalization for both symlink and hard link.
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Symbolic {
                    path: root.join("missing/sym"),
                    target: PathBuf::from("../bin/real"),
                }],
                &root,
            )
            .is_err()
        );
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Hard {
                    path: root.join("missing/hard"),
                    target: root.join("bin/real"),
                }],
                &root,
            )
            .is_err()
        );

        // Symlinked ancestor escaping `root` is rejected for both link kinds.
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside)?;
        symlink(&outside, root.join("escape"))?;
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Symbolic {
                    path: root.join("escape/sym"),
                    target: PathBuf::from("real"),
                }],
                &root,
            )
            .is_err()
        );
        assert!(
            create_archive_links(
                vec![PendingArchiveLink::Hard {
                    path: root.join("escape/hard"),
                    target: root.join("bin/real"),
                }],
                &root,
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_budget_and_pending_install_recovery_and_reaper_edges() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // ZIP extraction budget rejection (both declared size and streaming cap).
        let zip_path = dir.path().join("over-budget.zip");
        {
            let mut archive = zip::ZipWriter::new(File::create(&zip_path)?);
            let opts = zip::write::SimpleFileOptions::default();
            archive.start_file("big.txt", opts)?;
            archive.write_all(&[b'x'; 32])?;
            archive.finish()?;
        }
        let zip_err = extract_zip_sync_with_budget(&zip_path, &dir.path().join("out"), 0, 16)
            .expect_err("ZIP entry exceeding custom budget must fail");
        assert!(
            format!("{zip_err:#}").contains("configured limit of 16 bytes"),
            "unexpected ZIP budget error: {zip_err:#}"
        );
        let stream_dest = dir.path().join("stream-over-budget.bin");
        let mut budget = 16;
        let stream_err = copy_zip_entry_with_budget(
            &mut std::io::Cursor::new([b'x'; 32]),
            &stream_dest,
            &mut budget,
            16,
        )
        .expect_err("streaming copy exceeding custom budget must fail");
        assert!(
            format!("{stream_err:#}").contains("decompressed archive exceeds the 16 byte limit"),
            "unexpected streaming budget error: {stream_err:#}"
        );
        assert!(!stream_dest.exists());

        // Recoverable pending install directory is removed cleanly.
        let pending = dir.path().join("pending-1.0");
        fs::create_dir_all(&pending)?;
        fs::write(pending.join(INSTALL_PENDING_MARKER), b"1.0")?;
        require_unoccupied_install_destination(&pending)?;
        assert!(!pending.exists());

        // Reaper handles nonexistent dir, ENOTDIR inspection error, and non-directory path.
        let missing = dir.path().join("missing-versions");
        assert_eq!(
            reap_stale_staging_dirs(&missing, std::time::Duration::from_mins(1))
                .expect("missing versions dir"),
            0
        );
        let not_a_dir = dir.path().join("not-a-dir");
        fs::write(&not_a_dir, b"file")?;
        assert!(reap_stale_staging_dirs(&not_a_dir, std::time::Duration::from_mins(1)).is_err());
        assert!(
            reap_stale_staging_dirs(&not_a_dir.join("child"), std::time::Duration::from_mins(1))
                .is_err()
        );
        assert!(begin_download(&not_a_dir).is_err());

        // `begin_download` logs at DEBUG and continues when `.mutation.lock` is held.
        let versions = dir.path().join("locked-versions");
        let stale = versions.join(".download-old");
        fs::create_dir_all(&stale)?;
        let old = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
        File::open(&stale)?.set_modified(old)?;
        let _lease = try_lock_runtime_file(&versions, ".mutation.lock")?;
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();
        let dl = tracing::subscriber::with_default(subscriber, || begin_download(&versions))?;
        assert!(dl.path().is_dir());
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn download_bounded_sidecar_enforces_declared_and_streamed_limits() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (bytes, chunked_bytes) = temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let server = tokio::spawn(async move {
                    // Request 1: explicit Content-Length.
                    let (mut stream, _) = listener.accept().await.expect("accept sidecar client");
                    let mut req = Vec::new();
                    while !req.ends_with(b"\r\n\r\n") {
                        req.push(stream.read_u8().await.expect("read byte"));
                    }
                    let body = b"ok-sidecar";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).await.expect("write head");
                    stream.write_all(body).await.expect("write body");

                    // Request 2: chunked encoding (no Content-Length header).
                    let (mut stream, _) = listener.accept().await.expect("accept chunked client");
                    let mut req = Vec::new();
                    while !req.ends_with(b"\r\n\r\n") {
                        req.push(stream.read_u8().await.expect("read byte"));
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nchunk\r\n0\r\n\r\n",
                        )
                        .await
                        .expect("write chunked");
                });
                let url = format!("http://{addr}/checksums.txt");
                let bytes = download_bounded_sidecar(
                    &url,
                    MAX_SIDECAR_BYTES,
                    std::time::Duration::from_secs(5),
                )
                .await?;
                let chunked_bytes = download_bounded_sidecar(
                    &url,
                    MAX_SIDECAR_BYTES,
                    std::time::Duration::from_secs(5),
                )
                .await?;
                server.await.expect("sidecar server");
                Ok::<_, anyhow::Error>((bytes, chunked_bytes))
            })
        })?;
        assert_eq!(bytes, b"ok-sidecar");
        assert_eq!(chunked_bytes, b"chunk");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn runtime_archive_and_dir_helpers_reject_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_file = dir.path().join("archive.zip");
        fs::write(&real_file, b"not-a-zip")?;
        let sym_file = dir.path().join("sym-archive.zip");
        std::os::unix::fs::symlink(&real_file, &sym_file)?;

        let (size, ident) = archive_identity(&sym_file);
        assert_eq!(size, 0);
        assert!(ident.contains("unreadable"));
        let (_, dir_ident) = archive_identity(dir.path());
        assert!(dir_ident.contains("not a regular file"));

        let dest = dir.path().join("dest");
        assert!(extract_zip_sync_with_budget(&sym_file, &dest, 0, 1024).is_err());

        let real_sub = dir.path().join("real-sub");
        fs::create_dir(&real_sub)?;
        let sym_sub = dir.path().join("sym-sub");
        std::os::unix::fs::symlink(&real_sub, &sym_sub)?;
        assert!(clear_dir_contents(&sym_sub).is_err());
        assert!(open_regular_runtime_archive(dir.path()).is_err());
        assert!(ensure_removable_version_dir(&dir.path().join("missing-ver")).is_err());
        assert!(ensure_removable_version_dir(&sym_sub).is_err());
        assert!(ensure_removable_version_dir(&real_sub).is_ok());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn clear_dir_contents_removes_files_dirs_and_symlinks_without_following() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let staging = dir.path().join("staging");
        let outside = dir.path().join("outside");
        fs::create_dir_all(staging.join("nested/sub"))?;
        fs::create_dir_all(&outside)?;
        fs::write(staging.join("file.txt"), b"hello")?;
        fs::write(staging.join("nested/sub/deep.txt"), b"deep")?;
        fs::write(outside.join("keep.txt"), b"safe")?;
        std::os::unix::fs::symlink(&outside, staging.join("link-to-dir"))?;

        clear_dir_contents(&staging)?;
        assert!(staging.is_dir());
        assert_eq!(fs::read_dir(&staging)?.count(), 0);
        assert!(
            outside.join("keep.txt").is_file(),
            "clear_dir_contents must unlink directory symlinks without deleting targets"
        );
        Ok(())
    }

    #[test]
    fn version_sort_key_and_partial_version_helpers_match_semantics() {
        assert_eq!(
            VersionSortKey::parse("1.01.0"),
            VersionSortKey::parse("v1.1.0")
        );
        assert!(VersionSortKey::parse("1.2.0-rc.1") < VersionSortKey::parse("1.2.0"));
        let mut items = vec!["1.2.0", "v1.2.0", "1.10.0", "1.2.0-rc.1"];
        sort_versions_desc_by(&mut items, |item| item);
        assert_eq!(items, vec!["1.10.0", "1.2.0", "v1.2.0", "1.2.0-rc.1"]);

        assert!(is_partial_version("20"));
        assert!(is_partial_version("v3.12"));
        assert!(is_partial_version("V3.12"));
        assert!(!is_partial_version(""));
        assert!(!is_partial_version("3.12.1"));
        assert!(!is_partial_version("latest"));

        let available = vec![
            "v3.12.1".to_owned(),
            "3.12.7".to_owned(),
            "3.120.0".to_owned(),
        ];
        assert_eq!(
            resolve_partial_version(&available, "V3.12"),
            Some("3.12.7".to_owned())
        );
        assert_eq!(resolve_partial_version(&available, "3.12.1.0"), None);
        assert_eq!(resolve_partial_version(&available, ""), None);
    }

    #[test]
    fn optional_existing_maps_ok_not_found_and_other_errors() {
        assert_eq!(
            optional_existing(Ok(7usize), "ctx").expect("ok value"),
            Some(7)
        );
        assert_eq!(
            optional_existing::<usize>(Err(io::Error::from(io::ErrorKind::NotFound)), "ctx")
                .expect("not found maps to None"),
            None
        );
        let error = optional_existing::<usize>(
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            "failed to access entry",
        )
        .expect_err("non-NotFound error must propagate");
        assert!(format!("{error:#}").contains("failed to access entry"));
    }
}
