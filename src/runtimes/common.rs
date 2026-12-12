//! Common utilities for runtime managers
//!
//! Shared functionality for downloading, extracting, and managing runtime versions.

mod activation;
mod staging;
mod transfer;
mod versions;

pub(crate) use activation::{
    activate_version_with_lease, activate_version_with_linked_binary_with_lease,
    get_current_version, require_internal_runtime_binary, require_regular_file,
    set_current_version_with_lease,
};
pub(crate) use staging::{
    begin_staged_install, clear_dir_contents, complete_staged_install,
    complete_staged_install_with_lease, replace_staged_install, replace_staged_install_with_lease,
};
pub(crate) use versions::{
    is_partial_version, normalize_version, resolve_partial_version, version_cmp,
};

#[cfg(test)]
use transfer::ResumeRequest;
#[cfg(test)]
use transfer::{
    bounded_download_size, is_retryable_connect_error, stream_runtime_download_to_temp_with_limits,
    stream_runtime_download_to_temp_with_low_speed,
};
use transfer::{request_runtime_download, stream_runtime_download_to_temp};

use crate::core::http::BoundedResponseExt;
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
        let read = self.inner.read(buf)?;
        let read = u64::try_from(read).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "impossible read size while decompressing",
            )
        })?;
        if read > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed data exceeds the configured limit of {} bytes",
                    self.limit
                ),
            ));
        }
        self.remaining -= read;
        Ok(read as usize)
    }
}

/// In-memory sink that refuses to grow past a decompressed-size budget.
///
/// The sink errors as soon as the budget is exhausted, so decompression stops
/// before the backing file or buffer can grow past the cap.
pub(crate) struct BudgetedWriter<W> {
    inner: W,
    written: u64,
    budget: u64,
}

impl<W> BudgetedWriter<W> {
    pub(crate) fn new(inner: W, budget: u64) -> Self {
        Self {
            inner,
            written: 0,
            budget,
        }
    }

    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for BudgetedWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let remaining = self.budget.saturating_sub(self.written);
        if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > remaining {
            return Err(std::io::Error::other(format!(
                "decompressed archive exceeds the {} byte limit",
                self.budget
            )));
        }
        let written = self.inner.write(buffer)?;
        self.written = self
            .written
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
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

#[cfg_attr(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    allow(dead_code, reason = "used by platform package database readers")
)]
pub(crate) struct BudgetedSink {
    buf: Vec<u8>,
    remaining: u64,
}

impl BudgetedSink {
    /// The configured maximum budget, for callers that delegate the choice.
    /// Only Debian-side extraction delegates today.
    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    pub(crate) fn max_budget() -> u64 {
        MAX_DECOMPRESSED_BYTES
    }

    /// Explicit budget: production callers pass [`MAX_DECOMPRESSED_BYTES`],
    /// tests pass a small budget so the abort path is exercisable without
    /// gigabyte allocations.
    #[cfg(test)]
    pub(crate) fn with_budget(budget: u64) -> Self {
        Self {
            buf: Vec::new(),
            remaining: budget,
        }
    }

    /// Test-only: exposes the accumulated buffer for size assertions.
    #[cfg(test)]
    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

struct BorrowedBudgetedWriter<'a, W> {
    inner: W,
    remaining: &'a mut u64,
}

impl<W: Write> Write for BorrowedBudgetedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let length = u64::try_from(buf.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "impossible write size")
        })?;
        if length > *self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed data exceeds the maximum supported size of {MAX_DECOMPRESSED_BYTES} bytes"
                ),
            ));
        }
        let written = self.inner.write(buf)?;
        *self.remaining -= u64::try_from(written).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "impossible write size")
        })?;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn copy_with_budget<R: Read, W: Write>(
    reader: &mut R,
    writer: W,
    remaining: &mut u64,
) -> std::io::Result<u64> {
    std::io::copy(
        reader,
        &mut BorrowedBudgetedWriter {
            inner: writer,
            remaining,
        },
    )
}

impl Write for BudgetedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let len = buf.len() as u64;
        if len > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed data exceeds the maximum supported size of {MAX_DECOMPRESSED_BYTES} bytes"
                ),
            ));
        }
        self.remaining -= len;
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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

/// Stage an artifact for a caller's detached-signature verification.
///
/// This shares the bounded transfer and validated resume path with checksum
/// downloads. The returned file is unverified and is deleted on drop. Archives
/// require signature verification before extraction/publication; signing-key
/// bundles require pinned-fingerprint validation before caching.
pub(crate) async fn download_to_temp_for_signature(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
) -> Result<tempfile::TempPath> {
    crate::core::http::validate_download_url(url)?;
    let (temporary_path, _) = stream_runtime_download_to_temp::<Sha256, _, _>(
        &extract_domain(url),
        |resume| request_runtime_download(client, url, resume),
        dest,
    )
    .await?;
    Ok(temporary_path)
}

/// Download a file with progress bar and checksum verification.
pub async fn download_with_progress(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected_sha256: &str,
) -> Result<()> {
    // Vendor metadata supplies this URL: pin it to TLS on routable hosts so
    // tampered metadata cannot aim downloads at plain HTTP or private
    // network services.
    crate::core::http::validate_download_url(url)?;

    let (temporary_path, actual) = stream_runtime_download_to_temp::<Sha256, _, _>(
        &extract_domain(url),
        |resume| request_runtime_download(client, url, resume),
        dest,
    )
    .await?;

    // Verify checksum before publishing the download to its final path.
    let expected = expected_sha256.trim();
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

/// Download a file with progress bar and SHA-512 verification.
///
/// Structural mirror of [`download_with_progress`] for vendors that publish
/// SHA-512 hashes (Microsoft's .NET release metadata).
pub async fn download_with_progress_sha512(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected_sha512: &str,
) -> Result<()> {
    // Same metadata-supplied-URL pinning as the SHA-256 hot path.
    crate::core::http::validate_download_url(url)?;

    let (temporary_path, actual) = stream_runtime_download_to_temp::<Sha512, _, _>(
        &extract_domain(url),
        |resume| request_runtime_download(client, url, resume),
        dest,
    )
    .await?;

    // Verify checksum before publishing the download to its final path.
    let expected = expected_sha512.trim();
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
                symbolic_paths.push(path.clone());
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &path).with_context(|| {
                    format!(
                        "Failed to create archive symlink {} -> {}",
                        path.display(),
                        target.display()
                    )
                })?;
                #[cfg(not(unix))]
                anyhow::bail!(
                    "Runtime archive contains a symbolic link unsupported on this platform: {}",
                    path.display()
                );
            }
            PendingArchiveLink::Hard { path, target } => {
                let target = target
                    .canonicalize()
                    .context("Invalid archive hard link target")?;
                anyhow::ensure!(
                    target.starts_with(&root),
                    "Archive hard link escapes the extraction directory"
                );
                fs::hard_link(&target, &path).with_context(|| {
                    format!(
                        "Failed to create archive hard link {} -> {}",
                        path.display(),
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
    task.set_message("Extracting...");
    let mut pending_links = Vec::new();

    let mut entry_budget = ArchiveEntryBudget::default();
    for entry in archive.entries()? {
        let mut entry = entry?;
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

/// Synchronously extract selected entries from a .tar.gz component archive
/// with a bounded decompression budget.
///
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

/// Also backs whole-runtime extraction: [`extract_tar_gz`] calls this with the
/// default strip selector and [`MAX_DECOMPRESSED_BYTES`].
pub(crate) fn extract_component_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
    budget: u64,
    select: TarEntrySelector<'_>,
) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open archive: {}", archive_path.display()))?;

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

/// Owned-staging counterpart to [`extract_tar_gz_with_budget`].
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

    let mut file = match File::open(archive_path) {
        Ok(file) => file,
        Err(error) => return (0, format!("unreadable: {error}")),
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
/// whole-runtime extraction: [`extract_tar_xz`] calls this with the default
/// strip selector and [`MAX_DECOMPRESSED_BYTES`].
pub(crate) fn extract_component_tar_xz(
    archive_path: &Path,
    dest_dir: &Path,
    budget: u64,
    select: TarEntrySelector<'_>,
) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open archive: {}", archive_path.display()))?;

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

fn extract_zip_sync(archive_path: &Path, dest_dir: &Path, strip_components: usize) -> Result<()> {
    let mut task_guard = ExtractTaskGuard::start(archive_path);
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open archive: {}", archive_path.display()))?;

    let mut archive = zip::ZipArchive::new(file).context("Failed to read ZIP archive")?;
    task_guard.task().set_message("Extracting...");

    fs::create_dir_all(dest_dir)?;
    let mut remaining_budget = MAX_DECOMPRESSED_BYTES;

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
                "decompressed ZIP data exceeds the maximum supported size of {MAX_DECOMPRESSED_BYTES} bytes"
            );
            let mut outfile = File::create(&dest_path)?;
            copy_with_budget(&mut file, &mut outfile, &mut remaining_budget)
                .context("Runtime ZIP exceeded decompression budget")?;

            // Preserve ordinary permission bits on Unix; never restore
            // setuid, setgid, or sticky bits from an untrusted archive.
            #[cfg(unix)]
            if let Some(mode) = file.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dest_path, fs::Permissions::from_mode(mode & 0o777))?;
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

/// Own download files until verification and extraction finish.
///
/// The versions directory must already exist. The private directory is removed
/// on ordinary return, error, or task cancellation; concurrent installs never
/// share an archive path even when vendors reuse the same asset filename.
pub(crate) fn begin_download(versions_dir: &Path) -> Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(".download-")
        .tempdir_in(versions_dir)
        .context("Failed to create private runtime download directory")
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

pub(crate) fn try_lock_runtime_use(versions_dir: &Path) -> Result<RuntimeLease> {
    lock_runtime_file(versions_dir, ".mutation.lock", RuntimeLockMode::Use)
}

#[derive(Clone, Copy)]
pub(super) enum RuntimeLockMode {
    Mutation,
    Use,
}

pub(super) fn lock_runtime_file(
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
    anyhow::ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "Unsafe runtime install lock"
    );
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
        name if super::NATIVE_RUNTIMES.contains(&name) => Path::new("bin").join(name),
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
                    use std::os::unix::fs::PermissionsExt as _;
                    metadata.is_file()
                        && metadata.len() > 0
                        && metadata.permissions().mode() & 0o111 != 0
                })
        })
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
        Ok(_) => anyhow::bail!("{}", blocked_install_destination(version_dir)),
    }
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
        if !metadata.file_type().is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let current_uid = nix::unistd::geteuid().as_raw();
            if (metadata.uid() != 0 && metadata.uid() != current_uid)
                || metadata.mode() & 0o022 != 0
            {
                return false;
            }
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
    // Non-standard roots have no trustworthy ownership boundary. Keep the
    // leaf-only fallback for system-managed paths such as `/opt`, while all
    // user-controlled runtime layouts above validate their full chain.
    is_trusted_runtime_dir_chain(path, path)
}

/// Activate a runtime version only after its expected binary is a regular file.
pub(crate) fn activate_version(
    versions_dir: &Path,
    version: &str,
    expected_binary: &Path,
) -> Result<()> {
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    activate_version_with_lease(versions_dir, version, expected_binary, &mutation_lease)
}

/// Activate a runtime whose vendor launcher may be an internal symlink.
///
/// The resolved launcher must remain inside the real version directory and end
/// at a regular file. Absolute or relative links that escape the version tree
/// fail closed.
pub(crate) fn activate_version_with_linked_binary(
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
    if !is_valid_version_dir(&version_dir) {
        if fs::symlink_metadata(&version_dir).is_ok() {
            anyhow::bail!(
                "Version {version} is not installed; nothing to remove. {}",
                blocked_install_destination(&version_dir)
            );
        }
        anyhow::bail!("Version {version} is not installed; nothing to remove");
    }
    if fs::read_link(versions_dir.join("current"))
        .ok()
        .is_some_and(|target| target.ends_with(version))
    {
        anyhow::bail!("Version {version} is active; switch to another version before removing it");
    }
    fs::remove_dir_all(&version_dir).with_context(|| {
        format!(
            "Failed to remove runtime version directory: {}",
            version_dir.display()
        )
    })?;
    Ok(())
}

/// Create or update the "current" symlink
#[cfg(test)]
pub(crate) fn set_current_version(versions_dir: &Path, version: &str) -> Result<()> {
    crate::core::security::validate_runtime_version(version)?;
    let mutation_lease = try_lock_runtime_file(versions_dir, ".mutation.lock")?;
    set_current_version_with_lease(versions_dir, version, &mutation_lease)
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
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Skip the "current" symlink and dot-prefixed entries (e.g. staging
        // directories left by an interrupted install, which must never be
        // reported as installed versions).
        if name.starts_with('.') || name == "current" || !is_valid_version_dir(&entry.path()) {
            continue;
        }
        versions.push(name);
    }

    versions.sort_by(|a, b| version_cmp(b, a).then_with(|| b.cmp(a)));
    Ok(versions)
}

/// Parse and validate a SHA-256 digest returned by a runtime vendor.
///
/// Vendors may serve the digest alone or as `"<hex>  <filename>"`; only the
/// digest is returned. Rejects anything that is not exactly 64 hex characters.
pub(crate) fn parse_sha256_digest(value: &str, source: &str) -> Result<String> {
    let digest = value
        .split_whitespace()
        .next()
        .and_then(|digest| digest.strip_prefix("sha256:").or(Some(digest)))
        .filter(|digest| digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow::anyhow!("Invalid SHA-256 digest returned by {source}"))?;
    Ok(digest.to_ascii_lowercase())
}

/// Validate a vendor-supplied SHA-512 checksum (128 lowercase hex digits),
/// accepting an optional `sha512:` prefix and manifest-style trailing text.
pub(crate) fn parse_sha512_digest(value: &str, source: &str) -> Result<String> {
    let digest = value
        .split_whitespace()
        .next()
        .and_then(|digest| digest.strip_prefix("sha512:").or(Some(digest)))
        .filter(|digest| digest.len() == 128 && digest.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow::anyhow!("Invalid SHA-512 digest returned by {source}"))?;
    Ok(digest.to_ascii_lowercase())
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
// Idiomatic in tests: panics on failure with clear error context
mod tests;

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
mod entry_budget_tests;
