//! Telemetry and install tracking
//!
//! Privacy-first telemetry that tracks install counts for GitHub badge display.
//! - Runtime telemetry is disabled by default and requires explicit opt-in
//! - Environment variables can override an opt-in and disable collection
//! - One-time install tracking is controlled independently by the installer
//! - Network failures never fail the requested command
//!
//! ## Enhanced Telemetry (opt-in)
//!
//! When the user enables runtime telemetry, additional events are collected:
//! - Command summaries (canonical command name, duration, success, backend)
//! - Session tracking (`session_id`, start/end times, command count)
//! - Performance metrics (metric name and duration)
//! - Feature usage (feature name and enabled state)
//! - Stable machine identifier
//! - Dashboard account token when this machine is linked (`omg account link`)
//!
//! Positional arguments, package names, search queries, paths, command output,
//! and raw error messages are never included.
//!
//! Events are persisted in a bounded local queue and sent on CLI exit. Failed
//! batches remain queued for a later invocation.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::core::telemetry_client::{CommandEvent, PerformanceEvent, SessionEvent, TelemetryEvent};

/// Maximum queue size before dropping old events
const MAX_QUEUE_SIZE: usize = 5000;
/// Maximum persisted queue file size (8 MiB): a full 5,000-event queue exceeds
/// `mise_env`'s 1 MiB cap, while still bounding untrusted disk reads.
const MAX_QUEUE_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum persisted session file size (64 KiB).
const MAX_SESSION_FILE_BYTES: u64 = 64 * 1024;
/// Persist queue to disk every N events
const PERSIST_EVERY_N_EVENTS: u32 = 10;
/// Persist queue to disk every N seconds
const PERSIST_INTERVAL_SECS: i64 = 30;
/// Current on-disk telemetry queue format.
const QUEUE_FORMAT_VERSION: u32 = 1;
/// Current on-disk telemetry session format.
const SESSION_FORMAT_VERSION: u32 = 1;

/// Install telemetry payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallPayload {
    /// Anonymous install ID (UUID v4)
    pub install_id: String,
    /// Install timestamp (ISO 8601)
    pub timestamp: String,
    /// OMG version
    pub version: String,
    /// Platform (e.g., "linux-x86_64")
    pub platform: String,
    /// Package manager backend (arch/debian)
    pub backend: String,
}

/// Marker file content
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstallMarker {
    install_id: String,
    timestamp: String,
    version: String,
}

/// Check if telemetry is opted out
#[must_use]
pub fn is_telemetry_opt_out() -> bool {
    if crate::core::paths::test_mode() {
        return true;
    }

    // Check environment variables first (highest priority)
    let env_opt_out = env_value_matches("OMG_TELEMETRY", &["0", "false", "off", "no"])
        || env_value_matches("OMG_DISABLE_TELEMETRY", &["1", "true", "on", "yes"]);

    if env_opt_out {
        return true;
    }

    settings_file_opts_out()
}

/// Identity of the config file a cached opt-out verdict was read from.
/// Same shape as the pacman_db cache contract: the verdict is reused while
/// the file at the path keeps its size and mtime, and any save, rewrite,
/// or replacement misses and re-parses. A missed identity re-reads on the
/// next call, so a torn read can never stick.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OptOutCacheKey {
    path: PathBuf,
    len: Option<u64>,
    mtime: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
}

static OPT_OUT_CACHE: Mutex<Option<(OptOutCacheKey, bool)>> = Mutex::new(None);

/// File half of the opt-out verdict. Environment overrides stay live above
/// this: they are process state a test or wrapper can change at any time,
/// while the file half is stable until the file itself changes.
fn settings_file_opts_out() -> bool {
    let Ok(path) = crate::config::Settings::config_path() else {
        return load_opt_out_uncached();
    };
    settings_file_opts_out_at(&path, load_opt_out_uncached)
}

fn settings_file_opts_out_at(path: &std::path::Path, load_uncached: impl FnOnce() -> bool) -> bool {
    let key = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            #[cfg(unix)]
            let dev_ino = {
                use std::os::unix::fs::MetadataExt as _;
                Some((metadata.dev(), metadata.ino()))
            };
            OptOutCacheKey {
                path: path.to_path_buf(),
                len: Some(metadata.len()),
                mtime: metadata.modified().ok(),
                #[cfg(unix)]
                dev_ino,
            }
        }
        // Symlinks and non-regular files must never reuse a cached verdict so
        // `Settings::load()` can fail closed every time.
        Ok(_) => return load_uncached(),
        Err(_) => OptOutCacheKey {
            path: path.to_path_buf(),
            len: None,
            mtime: None,
            #[cfg(unix)]
            dev_ino: None,
        },
    };
    {
        let cached = OPT_OUT_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_key, verdict)) = cached.as_ref()
            && *cached_key == key
        {
            return *verdict;
        }
    }
    let verdict = load_uncached();
    *OPT_OUT_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((key, verdict));
    verdict
}

fn load_opt_out_uncached() -> bool {
    // Configuration errors fail closed. A malformed settings file must not
    // silently reverse a user's privacy choice and re-enable telemetry.
    match crate::config::Settings::load() {
        Ok(settings) => !settings.telemetry_enabled,
        Err(error) => {
            tracing::warn!("Disabling telemetry because settings could not be loaded: {error:#}");
            true
        }
    }
}

/// Case-insensitive check of an environment variable against a set of
/// accepted values, so `off`, `OFF`, and `Off` all behave identically.
fn env_value_matches(name: &str, accepted: &[&str]) -> bool {
    std::env::var(name).is_ok_and(|value| accepted.iter().any(|a| value.eq_ignore_ascii_case(a)))
}

/// Check if this is the first run
pub fn is_first_run() -> bool {
    let marker_path = super::paths::installed_marker_path();
    !marker_path.exists()
}

/// Generate or load install ID
///
/// A corrupt or unreadable marker falls back to a fresh ID rather than
/// failing: install telemetry must never break a user command, and the next
/// successful `create_marker` repairs the file.
fn generate_or_load_id() -> String {
    let marker_path = super::paths::installed_marker_path();

    if marker_path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        match crate::config::mise_env::read_bounded_regular_file(&marker_path).and_then(|content| {
            let content = content.context("Install marker disappeared")?;
            Ok(serde_json::from_str::<InstallMarker>(&content)?.install_id)
        }) {
            Ok(install_id) => return install_id,
            Err(error) => tracing::debug!(
                "Install marker unreadable ({}), regenerating install ID: {error}",
                marker_path.display()
            ),
        }
    }
    uuid::Uuid::new_v4().to_string()
}

/// Get platform string (e.g., "linux-x86_64")
fn get_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Format a timestamp as millisecond-precision UTC ISO 8601.
///
/// https://docs.rs/jiff/latest/jiff/fmt/strtime/index.html#supported-directives
/// (`%.3fZ` always emits exactly three fractional digits).
fn format_iso8601_ms(timestamp: jiff::Timestamp) -> String {
    timestamp.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Current UTC timestamp formatted as millisecond-precision ISO 8601.
///
/// Shared by session state and event payloads so every emitted timestamp uses
/// one canonical format.
pub(crate) fn now_iso8601_ms() -> String {
    format_iso8601_ms(jiff::Timestamp::now())
}

/// Persist telemetry state on a best-effort basis. Telemetry must never fail a
/// user command, so persistence errors are logged at debug level only and the
/// in-memory state (authoritative for the current process) is left unchanged.
pub(crate) fn persist_best_effort(result: Result<()>) {
    if let Err(error) = result {
        tracing::debug!("Failed to persist telemetry state (non-fatal): {error}");
    }
}

/// Get the compiled package manager backend identifier (`arch`, `debian`,
/// `fedora`, `homebrew`, or `none`).
///
/// The available backends are fixed at compile time by feature flags, so
/// runtime distro detection is deliberately not consulted.
#[must_use]
pub fn get_backend() -> String {
    if cfg!(feature = "arch") {
        "arch".to_string()
    } else if cfg!(any(feature = "debian", feature = "debian-pure")) {
        "debian".to_string()
    } else if cfg!(feature = "fedora") {
        "fedora".to_string()
    } else if cfg!(any(feature = "macos", target_os = "macos")) {
        // Matches the homebrew module gate in `package_managers::mod`.
        "homebrew".to_string()
    } else {
        "none".to_string()
    }
}

/// Create install marker file
fn create_marker(install_id: &str) -> Result<()> {
    let marker_path = super::paths::installed_marker_path();

    // Installation telemetry can race other first-start writers.
    super::paths::ensure_data_dir()?;

    let marker = InstallMarker {
        install_id: install_id.to_string(),
        timestamp: jiff::Timestamp::now().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let content =
        serde_json::to_vec_pretty(&marker).context("Failed to serialize install marker")?;
    crate::core::safe_ops::atomic_write_file_sync(&marker_path, content)
        .with_context(|| format!("Failed to save install marker: {}", marker_path.display()))
}

/// Ping install telemetry endpoint
pub async fn ping_install() -> Result<()> {
    // Generate or load install ID
    let install_id = generate_or_load_id();

    // Create payload
    let payload = InstallPayload {
        install_id: install_id.clone(),
        timestamp: jiff::Timestamp::now().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: get_platform(),
        backend: get_backend(),
    };

    // Send ping with timeout
    let client = crate::core::http::shared_client();
    let response = client
        .post(super::service_api::INSTALL_PING)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await;

    match response {
        Ok(response) if response.status().is_success() => {
            tracing::debug!("Install telemetry ping successful");
        }
        Ok(response) => {
            tracing::debug!(
                "Install telemetry ping rejected with status {}",
                response.status()
            );
        }
        Err(error) => {
            tracing::debug!("Install telemetry ping failed: {error}");
        }
    }

    // This is deliberately one-shot best-effort telemetry; do not retry on a
    // later user command when the endpoint is unavailable.
    create_marker(&install_id)
}

// =============================================================================
// Enhanced Telemetry (opt-in)
// =============================================================================

/// Global event queue for batching
static EVENT_QUEUE: OnceLock<Mutex<EventQueue>> = OnceLock::new();
/// Serialize network flushes so an older snapshot cannot remove newer events.
static FLUSH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Global session state
static SESSION_STATE: OnceLock<Mutex<TelemetrySession>> = OnceLock::new();

/// Global CLI start time for startup metrics
static CLI_START_TIME: OnceLock<Instant> = OnceLock::new();

/// Strict persisted queue envelope.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedEventQueue {
    format_version: u32,
    events: Vec<TelemetryEvent>,
}

/// Event queue entry tracking whether it has already been persisted on disk.
#[derive(Debug)]
struct QueuedEvent {
    event: Arc<TelemetryEvent>,
    persisted: bool,
}

/// Event queue for batching telemetry events
#[derive(Debug)]
struct EventQueue {
    events: VecDeque<QueuedEvent>,
    events_since_persist: u32,
    last_persist: i64,
    persistence_enabled: bool,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self {
            events: VecDeque::new(),
            events_since_persist: 0,
            last_persist: jiff::Timestamp::now().as_second(),
            persistence_enabled: true,
        }
    }
}

impl EventQueue {
    fn push(&mut self, event: TelemetryEvent) {
        // Enforce bounded queue: drop oldest 25% when exceeding max size
        if self.events.len() >= MAX_QUEUE_SIZE {
            let drop_count = MAX_QUEUE_SIZE / 4;
            self.events.drain(..drop_count);
            tracing::warn!(
                "Telemetry queue exceeded {} events, dropped {} oldest events",
                MAX_QUEUE_SIZE,
                drop_count
            );
        }

        self.events.push_back(QueuedEvent {
            event: Arc::new(event),
            persisted: false,
        });
        self.events_since_persist = self.events_since_persist.saturating_add(1);
    }

    fn needs_persist(&self) -> bool {
        let now = jiff::Timestamp::now().as_second();
        self.events_since_persist >= PERSIST_EVERY_N_EVENTS
            || (now - self.last_persist) >= PERSIST_INTERVAL_SECS
    }

    fn snapshot(&self) -> Vec<Arc<TelemetryEvent>> {
        self.events
            .iter()
            .map(|entry| Arc::clone(&entry.event))
            .collect()
    }

    fn persisted_snapshot(&self) -> Vec<TelemetryEvent> {
        self.events
            .iter()
            .filter(|entry| entry.persisted)
            .map(|entry| entry.event.as_ref().clone())
            .collect()
    }

    fn unpersisted_snapshot(&self) -> Vec<Arc<TelemetryEvent>> {
        self.events
            .iter()
            .filter(|entry| !entry.persisted)
            .map(|entry| Arc::clone(&entry.event))
            .collect()
    }

    fn mark_persisted(&mut self, persisted: &[Arc<TelemetryEvent>]) {
        let identities: HashSet<_> = persisted.iter().map(Arc::as_ptr).collect();
        for entry in &mut self.events {
            if identities.contains(&Arc::as_ptr(&entry.event)) {
                entry.persisted = true;
            }
        }
        self.events_since_persist = 0;
        self.last_persist = jiff::Timestamp::now().as_second();
    }

    fn confirm_sent(&mut self, sent: &[Arc<TelemetryEvent>]) {
        // Retained snapshot Arcs prevent pointer reuse. A new occurrence of an
        // identical payload therefore cannot be acknowledged by an older batch.
        let identities: HashSet<_> = sent.iter().map(Arc::as_ptr).collect();
        self.events
            .retain(|entry| !identities.contains(&Arc::as_ptr(&entry.event)));
    }

    fn path() -> Result<PathBuf> {
        crate::core::paths::ensure_data_dir()?;
        Ok(telemetry_queue_path())
    }

    fn load() -> Self {
        let result = Self::path().and_then(|path| Self::load_from(&path));
        match result {
            Ok(queue) => queue,
            Err(error) => {
                tracing::warn!(
                    "Telemetry queue persistence disabled because its state is invalid: {error}"
                );
                Self {
                    persistence_enabled: false,
                    ..Self::default()
                }
            }
        }
    }

    fn load_from(path: &std::path::Path) -> Result<Self> {
        let loaded = load_versioned_json::<PersistedEventQueue>(
            path,
            "telemetry queue",
            QUEUE_FORMAT_VERSION,
            MAX_QUEUE_FILE_BYTES,
            |queue| queue.format_version,
        );
        let Some(persisted) = loaded? else {
            return Ok(Self::default());
        };
        let now = jiff::Timestamp::now().as_second();
        Ok(Self {
            events: persisted
                .events
                .into_iter()
                .map(|event| QueuedEvent {
                    event: Arc::new(event),
                    persisted: true,
                })
                .collect(),
            events_since_persist: 0,
            last_persist: now,
            persistence_enabled: true,
        })
    }

    fn save(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.persistence_enabled,
            "telemetry queue persistence is disabled after a load failure"
        );
        let path = Self::path()?;
        self.save_to(&path)
    }

    fn save_to(&mut self, path: &std::path::Path) -> Result<()> {
        anyhow::ensure!(
            self.persistence_enabled,
            "telemetry queue persistence is disabled after a load failure"
        );
        let unpersisted = self.unpersisted_snapshot();
        let payloads: Vec<TelemetryEvent> = unpersisted
            .iter()
            .map(|event| event.as_ref().clone())
            .collect();
        persist_queue_delta(path, &[], &payloads)?;
        self.mark_persisted(&unpersisted);
        Ok(())
    }
}

/// Merge this process's queue delta into the on-disk queue under the cross-process
/// sibling lock so concurrent `omg` invocations cannot clobber each other's events.
fn persist_queue_delta(
    path: &std::path::Path,
    remove_persisted: &[TelemetryEvent],
    append_unpersisted: &[TelemetryEvent],
) -> Result<()> {
    if remove_persisted.is_empty() && append_unpersisted.is_empty() {
        return Ok(());
    }
    let _lock = SiblingFileLock::acquire(path, "telemetry queue")?;
    let loaded = load_versioned_json::<PersistedEventQueue>(
        path,
        "telemetry queue",
        QUEUE_FORMAT_VERSION,
        MAX_QUEUE_FILE_BYTES,
        |queue| queue.format_version,
    );
    let mut disk_events = loaded?.map_or_else(Vec::new, |queue| queue.events);

    for sent in remove_persisted {
        if let Some(pos) = disk_events.iter().position(|existing| existing == sent) {
            disk_events.remove(pos);
        }
    }
    disk_events.extend(append_unpersisted.iter().cloned());
    if disk_events.len() > MAX_QUEUE_SIZE {
        let excess = disk_events.len() - MAX_QUEUE_SIZE;
        disk_events.drain(..excess);
    }

    let persisted = PersistedEventQueue {
        format_version: QUEUE_FORMAT_VERSION,
        events: disk_events,
    };
    let content = serde_json::to_vec(&persisted).context("Failed to serialize telemetry queue")?;
    crate::core::safe_ops::atomic_write_file_sync_private(path, content)
        .with_context(|| format!("Failed to save telemetry queue: {}", path.display()))?;
    Ok(())
}

/// Exclusive sibling lockfile guard (`<path>.lock`) with RAII `Drop` unlock.
/// Uses `O_NOFOLLOW | O_NONBLOCK | 0o600` plus regular-file / single-link
/// verification on Unix and explicit symlink rejection on non-Unix targets.
pub(crate) struct SiblingFileLock {
    file: std::fs::File,
    path: PathBuf,
    label: &'static str,
}

impl SiblingFileLock {
    pub(crate) fn acquire(state_path: &std::path::Path, label: &'static str) -> Result<Self> {
        let lock_path = state_path.with_extension("lock");
        Self::open_and_lock(&lock_path, label)
    }

    fn open_and_lock(lock_path: &std::path::Path, label: &'static str) -> Result<Self> {
        #[cfg(not(unix))]
        match std::fs::symlink_metadata(lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!(
                    "Refusing to open symlinked {label} lock: {}",
                    lock_path.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to stat {label} lock: {}", lock_path.display())
                });
            }
        }
        let mut lock_options = std::fs::OpenOptions::new();
        lock_options
            .create(true)
            .read(true)
            .write(true)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            lock_options
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let file = lock_options
            .open(lock_path)
            .with_context(|| format!("Failed to open {label} lock: {}", lock_path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("Failed to stat {label} lock: {}", lock_path.display()))?;
        anyhow::ensure!(
            metadata.is_file(),
            "{label} lock is not a regular file: {}",
            lock_path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            anyhow::ensure!(
                metadata.nlink() == 1,
                "{label} lock must have exactly one link: {}",
                lock_path.display()
            );
        }
        file.lock()
            .with_context(|| format!("Failed to lock {label}: {}", lock_path.display()))?;
        Ok(Self {
            file,
            path: lock_path.to_path_buf(),
            label,
        })
    }

    /// Acquire a lockfile using an anchored `openat` parent walk on Unix
    /// (verifying effective-user ownership, non-group/world-writable parent,
    /// `O_NOFOLLOW`, regular file, and `nlink == 1`), with a symlink-checked
    /// fallback on non-Unix targets.
    pub(crate) fn acquire_anchored(
        lock_path: &std::path::Path,
        label: &'static str,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            use std::path::Component;

            use rustix::fs::{Mode, OFlags, open, openat};

            let owner = nix::unistd::geteuid().as_raw();

            let parent = lock_path
                .parent()
                .with_context(|| format!("{label} lock has no parent"))?;
            let name = lock_path
                .file_name()
                .with_context(|| format!("{label} lock has no filename"))?;
            let directory_flags =
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let root = if parent.is_absolute() { "/" } else { "." };
            let mut directory = open(root, directory_flags, Mode::empty())?;
            for component in parent.components() {
                match component {
                    Component::RootDir | Component::CurDir => {}
                    Component::Normal(name) => {
                        directory = openat(&directory, name, directory_flags, Mode::empty())?;
                    }
                    Component::ParentDir | Component::Prefix(_) => {
                        anyhow::bail!("{label} lock path must not traverse parent directories");
                    }
                }
            }
            let directory = std::fs::File::from(directory);
            let metadata = directory.metadata()?;
            anyhow::ensure!(
                metadata.uid() == owner && metadata.mode() & 0o022 == 0,
                "{label} lock directory must be owned by the effective user and not writable by others"
            );

            // Keep lookup anchored to the opened directory even if an ancestor is replaced.
            let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let lock = openat(
                &directory,
                name,
                flags | OFlags::CREATE,
                Mode::RUSR | Mode::WUSR,
            );
            #[cfg(target_os = "macos")]
            let lock = lock.or_else(|error| {
                if error == rustix::io::Errno::NOENT {
                    // macOS can report ENOENT from concurrent O_CREAT opens even
                    // though another creator has installed the regular lock file.
                    // Open that existing entry once, without CREATE: never recreate
                    // a missing target or retry a removed directory. Keep the same
                    // parent fd, NOFOLLOW and all post-open ownership/type checks.
                    return openat(&directory, name, flags, Mode::empty());
                }
                Err(error)
            });
            let lock = lock.with_context(|| {
                // Keep the original errno and record descriptor-relative state only
                // on failure. This distinguishes a removed parent from a platform
                // open/create failure without changing the lock target.
                let parent_state = directory
                    .metadata()
                    .map(|entry| (entry.dev(), entry.ino(), entry.nlink()));
                let entry_state =
                    rustix::fs::statat(&directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .map(|entry| (entry.st_dev, entry.st_ino, entry.st_mode, entry.st_nlink));
                format!(
                    "Failed to open anchored {label} lock {}; parent (device, inode, links): \
                     {parent_state:?}; entry (device, inode, mode, links): {entry_state:?}",
                    name.display()
                )
            })?;
            let lock = std::fs::File::from(lock);
            let metadata = lock.metadata()?;
            anyhow::ensure!(metadata.is_file(), "{label} lock is not a regular file");
            anyhow::ensure!(
                metadata.nlink() == 1,
                "{label} lock must have exactly one link"
            );
            anyhow::ensure!(
                metadata.uid() == owner,
                "{label} lock is not owned by the effective user"
            );
            lock.lock()
                .with_context(|| format!("Failed to lock {label}"))?;
            Ok(Self {
                file: lock,
                path: lock_path.to_path_buf(),
                label,
            })
        }
        #[cfg(not(unix))]
        {
            Self::open_and_lock(lock_path, label)
        }
    }

    #[cfg(test)]
    pub(crate) fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.file.metadata()
    }
}

fn handle_unlock_result(result: std::io::Result<()>, path: &std::path::Path, label: &str) {
    if let Err(unlock_error) = result {
        let display_path = path.display();
        tracing::warn!(
            path = %display_path,
            %unlock_error,
            "Failed to release {label} lock"
        );
    }
}

impl Drop for SiblingFileLock {
    fn drop(&mut self) {
        handle_unlock_result(self.file.unlock(), &self.path, self.label);
    }
}

fn load_versioned_json<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    label: &str,
    expected_version: u32,
    max_bytes: u64,
    format_version: impl FnOnce(&T) -> u32,
) -> Result<Option<T>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.file_type().is_file(),
                "Refusing to read non-regular {label}: {}",
                path.display()
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect {label}: {}", path.display()));
        }
    }
    let Some(content) =
        crate::config::mise_env::read_bounded_regular_file_with_limit(path, max_bytes)
            .with_context(|| format!("Failed to read {label}: {}", path.display()))?
    else {
        return Ok(None);
    };
    let parsed = serde_json::from_str::<T>(&content)
        .with_context(|| format!("Malformed {label}: {}", path.display()))?;
    let version = format_version(&parsed);
    anyhow::ensure!(
        version == expected_version,
        "Unsupported {label} format version {version} (expected {expected_version})"
    );
    Ok(Some(parsed))
}

/// Session state for tracking CLI sessions
#[derive(Debug)]
pub struct TelemetrySession {
    /// Session ID (UUID)
    pub session_id: String,
    /// Session start timestamp
    pub started_at: String,
    /// Commands run this session
    pub commands_run: AtomicU32,
    /// Last activity timestamp in unix seconds
    pub last_activity: AtomicI64,
    /// Persist tracking
    persist_counter: u32,
    last_persist: i64,
    persistence_enabled: bool,
}

/// Serializable session state for persistence
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializableSession {
    format_version: u32,
    session_id: String,
    started_at: String,
    commands_run: u32,
    last_activity: i64,
}

impl Default for TelemetrySession {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySession {
    pub fn new() -> Self {
        let timestamp = jiff::Timestamp::now();
        let now = timestamp.as_second();
        Self {
            session_id: uuid::Uuid::new_v4().to_string(),
            started_at: format_iso8601_ms(timestamp),
            commands_run: AtomicU32::new(0),
            last_activity: AtomicI64::new(now),
            persist_counter: 0,
            last_persist: now,
            persistence_enabled: true,
        }
    }

    fn path() -> Result<PathBuf> {
        let data_dir = crate::core::paths::ensure_data_dir()?;
        Ok(data_dir.join("telemetry_session.json"))
    }

    fn load() -> Self {
        let result = Self::path().and_then(|path| Self::load_from(&path));
        match result {
            Ok(session) => session,
            Err(error) => {
                tracing::warn!(
                    "Telemetry session persistence disabled because its state is invalid: {error}"
                );
                Self {
                    persistence_enabled: false,
                    ..Self::default()
                }
            }
        }
    }

    fn load_from(path: &std::path::Path) -> Result<Self> {
        let loaded = load_versioned_json::<SerializableSession>(
            path,
            "telemetry session",
            SESSION_FORMAT_VERSION,
            MAX_SESSION_FILE_BYTES,
            |session| session.format_version,
        );
        let Some(session) = loaded? else {
            return Ok(Self::default());
        };
        session
            .started_at
            .parse::<jiff::Timestamp>()
            .with_context(|| {
                format!(
                    "Invalid telemetry session start timestamp: {}",
                    session.started_at
                )
            })?;
        let now = jiff::Timestamp::now().as_second();
        Ok(Self {
            session_id: session.session_id,
            started_at: session.started_at,
            commands_run: AtomicU32::new(session.commands_run),
            last_activity: AtomicI64::new(session.last_activity),
            persist_counter: 0,
            last_persist: now,
            persistence_enabled: true,
        })
    }

    fn save(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.persistence_enabled,
            "telemetry session persistence is disabled after a load failure"
        );
        let path = Self::path()?;
        let _lock = SiblingFileLock::acquire(&path, "telemetry session")?;
        let sess = SerializableSession {
            format_version: SESSION_FORMAT_VERSION,
            session_id: self.session_id.clone(),
            started_at: self.started_at.clone(),
            commands_run: self.commands_run.load(Ordering::Relaxed),
            last_activity: self.last_activity.load(Ordering::Relaxed),
        };
        let content =
            serde_json::to_vec_pretty(&sess).context("Failed to serialize telemetry session")?;
        crate::core::safe_ops::atomic_write_file_sync_private(&path, content)
            .with_context(|| format!("Failed to save telemetry session: {}", path.display()))?;

        // Reset persist tracking
        self.persist_counter = 0;
        self.last_persist = jiff::Timestamp::now().as_second();

        Ok(())
    }

    /// Increment command counter and update activity
    fn record_activity(&mut self) {
        self.commands_run.fetch_add(1, Ordering::Relaxed);
        self.last_activity
            .store(jiff::Timestamp::now().as_second(), Ordering::Relaxed);
        self.persist_counter = self.persist_counter.saturating_add(1);
    }

    /// Check if session needs to be persisted
    fn needs_persist(&self) -> bool {
        let now = jiff::Timestamp::now().as_second();
        self.persist_counter >= PERSIST_EVERY_N_EVENTS
            || (now - self.last_persist) >= PERSIST_INTERVAL_SECS
    }

    /// Check if session has expired (30 min inactivity)
    pub fn is_expired(&self) -> bool {
        let now = jiff::Timestamp::now().as_second();
        let last_activity = self.last_activity.load(Ordering::Relaxed);
        now.saturating_sub(last_activity) > 1800
    }

    /// Get session duration in seconds
    ///
    /// Parse the RFC 3339 start time and return elapsed whole seconds.
    pub fn duration_secs(&self) -> u64 {
        if let Ok(started) = self.started_at.parse::<jiff::Timestamp>() {
            let now = jiff::Timestamp::now().as_second();
            (now - started.as_second()).max(0) as u64
        } else {
            0
        }
    }
}

/// Get or create the event queue
fn get_event_queue() -> &'static Mutex<EventQueue> {
    EVENT_QUEUE.get_or_init(|| Mutex::new(EventQueue::load()))
}

fn telemetry_queue_path() -> PathBuf {
    crate::core::paths::data_dir().join("telemetry_queue.json")
}

fn purge_queue_file(path: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => crate::core::safe_ops::sync_parent_directory_sync(path).with_context(|| {
            format!(
                "Failed to make telemetry queue deletion durable: {}",
                path.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("Failed to delete telemetry queue: {}", path.display())),
    }
}

fn purge_queue(queue: Option<&Mutex<EventQueue>>, path: &std::path::Path) -> Result<()> {
    // Acquire the in-process queue mutex before the on-disk flock, matching
    // `EventQueue::save()` to prevent AB-BA deadlocks across threads.
    let mut queue_guard = match queue {
        Some(queue) => Some(queue.lock().map_err(|error| {
            anyhow::anyhow!("Failed to lock telemetry queue for purge: {error}")
        })?),
        None => None,
    };

    let _lock = if path.parent().is_some_and(std::path::Path::exists) {
        Some(SiblingFileLock::acquire(path, "telemetry queue")?)
    } else {
        None
    };

    if let Some(queue) = queue_guard.as_mut() {
        queue.events.clear();
        queue.events_since_persist = 0;
    }
    purge_queue_file(path)
}

/// Remove queued telemetry after a user opts out.
pub fn purge_persisted_queue() -> Result<()> {
    purge_queue(EVENT_QUEUE.get(), &telemetry_queue_path())
}

/// Get or create the session state
fn get_session() -> &'static Mutex<TelemetrySession> {
    SESSION_STATE.get_or_init(|| {
        let mut session = TelemetrySession::load();
        if session.is_expired() {
            session = TelemetrySession::new();
            persist_best_effort(session.save());
        }
        Mutex::new(session)
    })
}

/// Check if enhanced telemetry is enabled (opt-in, not account-gated)
#[must_use]
pub fn is_enhanced_telemetry_enabled() -> bool {
    !is_telemetry_opt_out()
}

/// Record CLI startup time
pub fn record_startup_time() {
    CLI_START_TIME.get_or_init(Instant::now);
}

/// Get CLI startup duration in milliseconds
#[must_use]
pub fn get_startup_duration_ms() -> Option<u64> {
    CLI_START_TIME
        .get()
        .map(|start| start.elapsed().as_millis() as u64)
}

/// Get current session ID
#[must_use]
pub fn get_session_id() -> String {
    if let Ok(session) = get_session().lock() {
        session.session_id.clone()
    } else {
        uuid::Uuid::new_v4().to_string()
    }
}

/// Queue an already-gated event for batching.
fn enqueue(event: TelemetryEvent) {
    if let Ok(mut queue) = get_event_queue().lock() {
        queue.push(event);

        // Only persist periodically, not on every event
        if queue.needs_persist() {
            persist_best_effort(queue.save());
        }
    } else {
        tracing::debug!("Telemetry queue lock poisoned; dropped one event (non-fatal)");
    }
}

/// Record command activity on the session and persist it periodically.
fn record_session_activity() {
    if let Ok(mut session) = get_session().lock() {
        session.record_activity();

        // Only persist periodically
        if session.needs_persist() {
            persist_best_effort(session.save());
        }
    } else {
        tracing::debug!("Telemetry session lock poisoned; activity not recorded (non-fatal)");
    }
}

/// Track one CLI command summary.
///
/// Only the canonical command name, duration, outcome, and compiled backend
/// are collected. Positional arguments, package names, search queries, file
/// paths, and raw error text never cross this boundary.
pub fn track_command_event(command: &str, duration_ms: u64, success: bool, backend: Option<&str>) {
    if !is_enhanced_telemetry_enabled() {
        return;
    }

    record_session_activity();

    enqueue(TelemetryEvent::Command(CommandEvent {
        command: command.to_string(),
        duration_ms,
        success,
        backend: backend.map(String::from),
    }));
}

/// Track performance metric
pub fn track_performance_event(metric_type: &str, duration_ms: u64) {
    if !is_enhanced_telemetry_enabled() {
        return;
    }

    let event = TelemetryEvent::Performance(PerformanceEvent {
        metric_type: metric_type.to_string(),
        duration_ms,
    });

    enqueue(event);
}

/// Track session start
pub fn track_session_start() {
    if !is_enhanced_telemetry_enabled() {
        return;
    }

    let event = TelemetryEvent::Session(SessionEvent {
        session_id: get_session_id(),
        event_type: "start".to_string(),
        start_time: Some(now_iso8601_ms()),
        end_time: None,
        commands_run: None,
        duration_secs: None,
    });

    enqueue(event);
}

/// Flush queued events (call periodically or on exit)
pub async fn flush_events() {
    flush_events_if(is_enhanced_telemetry_enabled()).await;
}

async fn flush_events_if(enabled: bool) {
    if !enabled {
        return;
    }

    let _flush_guard = FLUSH_LOCK.lock().await;
    flush_queue(
        get_event_queue(),
        crate::core::telemetry_client::send_batch,
        || !is_telemetry_opt_out(),
    )
    .await;
}

async fn flush_queue<SendBatch, Sending, Enabled>(
    queue: &Mutex<EventQueue>,
    send_batch: SendBatch,
    is_enabled: Enabled,
) where
    SendBatch: FnOnce(Vec<TelemetryEvent>) -> Sending,
    Sending: std::future::Future<Output = Result<()>>,
    Enabled: Fn() -> bool,
{
    flush_queue_at(queue, None, send_batch, is_enabled).await;
}

async fn flush_queue_at<SendBatch, Sending, Enabled>(
    queue: &Mutex<EventQueue>,
    path_override: Option<PathBuf>,
    send_batch: SendBatch,
    is_enabled: Enabled,
) where
    SendBatch: FnOnce(Vec<TelemetryEvent>) -> Sending,
    Sending: std::future::Future<Output = Result<()>>,
    Enabled: Fn() -> bool,
{
    let (events, sent_persisted) = match queue.lock() {
        Ok(queue) => (queue.snapshot(), queue.persisted_snapshot()),
        Err(error) => {
            tracing::warn!("Failed to lock telemetry queue: {error}");
            return;
        }
    };
    if events.is_empty() {
        return;
    }

    tracing::debug!("Flushing {} telemetry events", events.len());
    let payloads = events.iter().map(|event| event.as_ref().clone()).collect();
    let send_result = send_batch(payloads).await;

    let (remove_persisted, new_unpersisted, failure_context) = match send_result {
        Ok(()) => {
            let Ok(mut guard) = queue.lock() else {
                return;
            };
            guard.confirm_sent(&events);
            if !is_enabled() {
                guard.events.clear();
                return;
            }
            if !guard.persistence_enabled {
                tracing::warn!(
                    "Failed to persist telemetry queue after flush: \
                     telemetry queue persistence is disabled after a load failure"
                );
                return;
            }
            (
                sent_persisted,
                guard.unpersisted_snapshot(),
                "Failed to persist telemetry queue after flush",
            )
        }
        Err(error) => {
            tracing::debug!("Failed to flush telemetry events: {error}");
            let Ok(mut guard) = queue.lock() else {
                return;
            };
            if !is_enabled() {
                guard.events.clear();
                return;
            }
            if !guard.persistence_enabled {
                tracing::warn!(
                    "Failed to preserve telemetry queue after send failure: \
                     telemetry queue persistence is disabled after a load failure"
                );
                return;
            }
            (
                Vec::new(),
                guard.unpersisted_snapshot(),
                "Failed to preserve telemetry queue after send failure",
            )
        }
    };

    let append_payloads: Vec<TelemetryEvent> = new_unpersisted
        .iter()
        .map(|event| event.as_ref().clone())
        .collect();
    if remove_persisted.is_empty() && append_payloads.is_empty() {
        return;
    }

    let persist_result = tokio::task::spawn_blocking(move || {
        let path = match path_override {
            Some(path) => path,
            None => EventQueue::path()?,
        };
        persist_queue_delta(&path, &remove_persisted, &append_payloads)
    })
    .await;

    handle_persist_result(queue, &new_unpersisted, failure_context, persist_result);
}

fn handle_persist_result(
    queue: &Mutex<EventQueue>,
    new_unpersisted: &[Arc<TelemetryEvent>],
    failure_context: &str,
    persist_result: std::result::Result<Result<()>, tokio::task::JoinError>,
) {
    match persist_result {
        Ok(Ok(())) => {
            if let Ok(mut guard) = queue.lock() {
                guard.mark_persisted(new_unpersisted);
            }
        }
        Ok(Err(error)) => {
            tracing::warn!("{failure_context}: {error}");
        }
        Err(join_error) => {
            tracing::warn!("{failure_context}: {join_error}");
        }
    }
}

/// End session and flush all events (call on CLI exit)
pub async fn end_session_and_flush() {
    if !is_enhanced_telemetry_enabled() {
        return;
    }

    // Record session end event. A poisoned session lock must not skip the
    // final flush below — queued events are still delivered on CLI exit.
    let session_summary = get_session().lock().ok().map(|session| {
        (
            session.session_id.clone(),
            session.commands_run.load(Ordering::Relaxed),
            session.duration_secs(),
        )
    });

    if let Some((session_id, commands_run, duration_secs)) = session_summary {
        let event = TelemetryEvent::Session(SessionEvent {
            session_id,
            event_type: "end".to_string(),
            start_time: None,
            end_time: Some(now_iso8601_ms()),
            commands_run: Some(commands_run),
            duration_secs: Some(duration_secs),
        });

        enqueue(event);
    } else {
        tracing::debug!("Telemetry session lock poisoned; skipping session-end event");
    }

    // Flush all events
    flush_events().await;
}

/// Convenience timer for measuring operation duration
///
/// Dropping a timer without calling [`Timer::finish`] silently discards the
/// measurement, so constructing one is marked `#[must_use]`.
#[must_use]
pub struct Timer {
    start: Instant,
    operation: String,
}

impl Timer {
    /// Start a new timer for an operation (constructor for the `#[must_use]`
    /// [`Timer`]; the struct-level attribute covers dropped timers)
    pub fn new(operation: &str) -> Self {
        Self {
            start: Instant::now(),
            operation: operation.to_string(),
        }
    }

    /// Get elapsed time in milliseconds
    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Finish and record as performance event
    pub fn finish(self) {
        track_performance_event(&self.operation, self.elapsed_ms());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file half of the opt-out verdict follows the file, not the first
    /// read: enable, disable, re-read, and env override each resolve live.
    /// Serial because the verdict cache and `OMG_*` variables are process
    /// state shared with every other test in this binary.
    #[serial_test::serial]
    #[test]
    fn opt_out_verdict_tracks_config_file_and_env() {
        if crate::config::Settings::rerun_test_unprivileged(
            "core::telemetry::tests::opt_out_verdict_tracks_config_file_and_env",
        ) {
            return;
        }
        let dir = tempfile::TempDir::new().expect("isolated config dir");
        let config = dir.path().join("config.toml");
        let dir_str = dir.path().to_string_lossy().into_owned();
        let clean = [
            ("OMG_TEST_MODE", None),
            ("OMG_TELEMETRY", None),
            ("OMG_DISABLE_TELEMETRY", None),
            ("OMG_CONFIG_DIR", Some(dir_str.as_str())),
        ];
        let check = || {
            let borrowed: Vec<(&str, Option<&str>)> =
                clean.iter().map(|(key, value)| (*key, *value)).collect();
            temp_env::with_vars(&borrowed, is_telemetry_opt_out)
        };

        std::fs::write(&config, "telemetry_enabled = true\n").expect("enable config");
        assert!(!check());
        // An env opt-out shadows the cached enabled verdict.
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_CONFIG_DIR", Some(dir_str.as_str())),
                ("OMG_TELEMETRY", Some("0")),
            ],
            || assert!(is_telemetry_opt_out()),
        );
        assert!(!check());

        std::fs::write(&config, "telemetry_enabled = false\n").expect("disable config");
        assert!(check());
        assert!(check());

        std::fs::write(&config, "telemetry_enabled = true\n").expect("re-enable config");
        assert!(!check());
    }

    #[test]
    fn session_creation_initializes_counters() {
        let session = TelemetrySession::new();
        assert!(!session.session_id.is_empty());
        assert!(!session.started_at.is_empty());
        assert_eq!(session.commands_run.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn session_expires_after_inactivity() {
        let session = TelemetrySession::new();
        // Session should not be expired immediately
        assert!(!session.is_expired());

        // Set last activity to 31 minutes ago
        session
            .last_activity
            .store(jiff::Timestamp::now().as_second() - 1860, Ordering::Relaxed);
        assert!(session.is_expired());

        session.last_activity.store(i64::MIN, Ordering::Relaxed);
        assert!(session.is_expired());
    }

    #[test]
    fn event_queue_flushes_when_full_and_confirms_sent() {
        // Create a queue with current time for last_persist
        let now = jiff::Timestamp::now().as_second();
        let mut queue = EventQueue {
            events: VecDeque::new(),
            events_since_persist: 0,
            last_persist: now,
            persistence_enabled: true,
        };
        // Queue capacity is bounded; pushing past it trims the oldest events.
        for duration_ms in 0..6000 {
            queue.push(TelemetryEvent::Performance(PerformanceEvent {
                metric_type: "test".to_string(),
                duration_ms,
            }));
        }
        assert!(
            queue.events.len() <= MAX_QUEUE_SIZE,
            "queue must not grow beyond its configured capacity"
        );

        let snapshot = queue.snapshot();
        let queued = snapshot.len();
        let confirmed = queued / 2;
        queue.confirm_sent(&snapshot[..confirmed]);
        assert_eq!(queue.events.len(), queued - confirmed);
    }

    fn overlap_event(id: u64) -> TelemetryEvent {
        TelemetryEvent::Performance(PerformanceEvent {
            metric_type: "overlap-event".to_string(),
            duration_ms: id,
        })
    }

    fn overlap_event_ids<Event: std::borrow::Borrow<TelemetryEvent>>(events: &[Event]) -> Vec<u64> {
        events
            .iter()
            .map(|event| match std::borrow::Borrow::borrow(event) {
                TelemetryEvent::Performance(event) if event.metric_type == "overlap-event" => {
                    event.duration_ms
                }
                _ => panic!("unexpected overlap fixture event"),
            })
            .collect()
    }

    #[test]
    fn telemetry_acknowledgement_retains_unsent_event_after_cap_eviction() {
        let mut queue = EventQueue::default();
        for id in 0..MAX_QUEUE_SIZE as u64 {
            queue.push(overlap_event(id));
        }
        // These are the actual queue operations on either side of send_batch's
        // await in flush_events. The held batch never contains this new event.
        let sent = queue.snapshot();
        assert_eq!(overlap_event_ids(&sent), (0..5000).collect::<Vec<_>>());
        queue.push(overlap_event(5000));
        queue.confirm_sent(&sent);
        assert_eq!(overlap_event_ids(&queue.snapshot()), vec![5000]);
    }

    #[test]
    fn telemetry_acknowledgement_retains_unsent_event_without_eviction() {
        let mut queue = EventQueue::default();
        for id in [10, 11, 12] {
            queue.push(overlap_event(id));
        }
        let sent = queue.snapshot();
        assert_eq!(overlap_event_ids(&sent), vec![10, 11, 12]);
        queue.push(overlap_event(13));
        queue.confirm_sent(&sent);
        assert_eq!(overlap_event_ids(&queue.snapshot()), vec![13]);
    }

    #[test]
    fn telemetry_acknowledgement_failure_preserves_remaining_unsent_events() {
        let mut queue = EventQueue::default();
        for id in 0..MAX_QUEUE_SIZE as u64 {
            queue.push(overlap_event(id));
        }
        let sent = queue.snapshot();
        assert_eq!(overlap_event_ids(&sent), (0..5000).collect::<Vec<_>>());
        queue.push(overlap_event(5000));
        // A rejected batch has no acknowledgement. Only the documented oldest
        // quarter eviction may remove records; the newly queued event survives.
        assert_eq!(
            overlap_event_ids(&queue.snapshot()),
            (1250..=5000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn telemetry_acknowledgement_distinguishes_identical_unsent_payloads() {
        let mut queue = EventQueue::default();
        for _ in 0..MAX_QUEUE_SIZE {
            queue.push(overlap_event(777));
        }
        let sent = queue.snapshot();
        queue.push(overlap_event(777));
        queue.confirm_sent(&sent);
        assert_eq!(overlap_event_ids(&queue.snapshot()), vec![777]);
    }

    #[test]
    fn telemetry_acknowledgement_partial_evicted_batch_keeps_other_events() {
        let mut queue = EventQueue::default();
        for id in 0..MAX_QUEUE_SIZE as u64 {
            queue.push(overlap_event(id));
        }
        let sent = queue.snapshot();
        queue.push(overlap_event(5000));
        // These acknowledged occurrences were already removed by capacity
        // eviction. Their acknowledgement must not remove different records.
        queue.confirm_sent(&sent[..1250]);
        assert_eq!(
            overlap_event_ids(&queue.snapshot()),
            (1250..=5000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn telemetry_acknowledgement_after_purge_keeps_new_occurrence() {
        let directory = tempfile::tempdir().expect("queue purge fixture");
        let path = directory.path().join("queue.json");
        let mut queue = EventQueue::default();
        queue.push(overlap_event(777));
        let sent = queue.snapshot();
        let queue = Mutex::new(queue);
        purge_queue(Some(&queue), &path).expect("purge captured queue");
        let mut queue = queue.lock().expect("lock replacement queue");
        queue.push(overlap_event(777));
        queue.confirm_sent(&sent);
        assert_eq!(overlap_event_ids(&queue.snapshot()), vec![777]);
    }

    async fn held_flush_result(initial_count: usize, accepted: bool) -> Vec<u64> {
        use tokio::sync::oneshot;

        let mut state = EventQueue {
            // Fixture never resolves production filesystem paths; save refuses
            // locally. The real flush still applies its memory acknowledgement.
            persistence_enabled: false,
            ..EventQueue::default()
        };
        for id in 0..initial_count as u64 {
            state.push(overlap_event(id));
        }
        let queue = std::sync::Arc::new(Mutex::new(state));
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let flush_queue_state = queue.clone();
        let task = tokio::spawn(async move {
            flush_queue(
                &flush_queue_state,
                |events| async move {
                    snapshot_tx
                        .send(overlap_event_ids(&events))
                        .expect("publish actual sent batch");
                    release_rx.await.expect("sender release");
                    anyhow::ensure!(accepted, "fixture sender rejected batch");
                    Ok(())
                },
                || true,
            )
            .await;
        });
        let sent = snapshot_rx.await.expect("flush reached held sender");
        assert_eq!(sent, (0..initial_count as u64).collect::<Vec<_>>());
        queue
            .lock()
            .expect("lock producer queue")
            .push(overlap_event(initial_count as u64));
        release_tx.send(()).expect("release sender");
        task.await.expect("joined actual flush");
        let remaining = queue.lock().expect("lock completed queue").snapshot();
        overlap_event_ids(&remaining)
    }

    #[tokio::test]
    async fn telemetry_flush_retains_unsent_event_after_cap_eviction() {
        assert_eq!(held_flush_result(5000, true).await, vec![5000]);
    }

    #[tokio::test]
    async fn telemetry_flush_retains_unsent_event_without_eviction() {
        assert_eq!(held_flush_result(3, true).await, vec![3]);
    }

    #[tokio::test]
    async fn telemetry_flush_sender_failure_preserves_remaining_events() {
        assert_eq!(
            held_flush_result(5000, false).await,
            (1250..=5000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn malformed_persisted_telemetry_is_rejected_without_modification() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let queue_path = directory.path().join("queue.json");
        let session_path = directory.path().join("session.json");
        std::fs::write(&queue_path, b"{bad-queue").expect("write malformed queue");
        std::fs::write(&session_path, b"{bad-session").expect("write malformed session");

        let queue_error =
            EventQueue::load_from(&queue_path).expect_err("malformed queue must be rejected");
        let session_error = TelemetrySession::load_from(&session_path)
            .expect_err("malformed session must be rejected");

        assert!(
            queue_error
                .to_string()
                .contains("Malformed telemetry queue")
        );
        assert!(
            session_error
                .to_string()
                .contains("Malformed telemetry session")
        );
        assert_eq!(
            std::fs::read(&queue_path).expect("read malformed queue"),
            b"{bad-queue"
        );
        assert_eq!(
            std::fs::read(&session_path).expect("read malformed session"),
            b"{bad-session"
        );
        assert!(EventQueue::load_from(directory.path()).is_err());
        assert!(EventQueue::load_from(&directory.path().join("missing.json")).is_ok());
        assert!(
            TelemetrySession::load_from(&directory.path().join("missing-session.json")).is_ok()
        );
    }

    #[test]
    fn persisted_telemetry_requires_the_current_format_version() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let queue_path = directory.path().join("queue.json");
        let session_path = directory.path().join("session.json");

        std::fs::write(
            &queue_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": QUEUE_FORMAT_VERSION,
                "events": []
            }))
            .expect("serialize current queue"),
        )
        .expect("write current queue");
        std::fs::write(
            &session_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": SESSION_FORMAT_VERSION,
                "session_id": "session-id",
                "started_at": "2025-01-01T00:00:00.000Z",
                "commands_run": 1,
                "last_activity": 1
            }))
            .expect("serialize current session"),
        )
        .expect("write current session");

        assert!(EventQueue::load_from(&queue_path).is_ok());
        assert!(TelemetrySession::load_from(&session_path).is_ok());

        std::fs::write(&queue_path, b"[]").expect("write obsolete raw queue");
        std::fs::write(
            &session_path,
            br#"{"session_id":"old","started_at":"old","commands_run":0,"last_activity":0}"#,
        )
        .expect("write unversioned session");
        assert!(
            EventQueue::load_from(&queue_path).is_err(),
            "unversioned queue must be rejected"
        );
        assert!(
            TelemetrySession::load_from(&session_path).is_err(),
            "unversioned session must be rejected"
        );

        std::fs::write(
            &queue_path,
            format!(
                r#"{{"format_version":{},"events":[]}}"#,
                QUEUE_FORMAT_VERSION + 1
            ),
        )
        .expect("write forward queue");
        std::fs::write(
            &session_path,
            format!(
                r#"{{"format_version":{},"session_id":"future","started_at":"future","commands_run":0,"last_activity":0}}"#,
                SESSION_FORMAT_VERSION + 1
            ),
        )
        .expect("write forward session");
        assert!(
            EventQueue::load_from(&queue_path)
                .expect_err("forward queue must be rejected")
                .to_string()
                .contains("Unsupported telemetry queue format version")
        );
        assert!(
            TelemetrySession::load_from(&session_path)
                .expect_err("forward session must be rejected")
                .to_string()
                .contains("Unsupported telemetry session format version")
        );
    }

    #[test]
    fn persisted_session_rejects_invalid_start_timestamp() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("session.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "format_version": SESSION_FORMAT_VERSION,
                "session_id": "session-id",
                "started_at": "not-a-timestamp",
                "commands_run": 0,
                "last_activity": 0
            })
            .to_string(),
        )
        .expect("write invalid session");

        let error = TelemetrySession::load_from(&path)
            .expect_err("invalid timestamp must not enter session state");
        assert!(
            error
                .to_string()
                .contains("Invalid telemetry session start")
        );
    }

    #[test]
    fn timer_measures_elapsed_time() {
        let timer = Timer::new("test_operation");
        std::thread::sleep(std::time::Duration::from_millis(10));
        let elapsed = timer.elapsed_ms();
        assert!(elapsed >= 10);
    }

    #[test]
    fn backend_name_matches_compiled_features() {
        let expected = if cfg!(feature = "arch") {
            "arch"
        } else if cfg!(any(feature = "debian", feature = "debian-pure")) {
            "debian"
        } else if cfg!(feature = "fedora") {
            "fedora"
        } else if cfg!(any(feature = "macos", target_os = "macos")) {
            "homebrew"
        } else {
            "none"
        };
        assert_eq!(get_backend(), expected);
    }

    #[test]
    fn telemetry_queue_purge_clears_initialized_memory_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("temp directory");
        let queue_path = directory.path().join("telemetry_queue.json");
        std::fs::write(&queue_path, b"queued telemetry").expect("write queue fixture");
        let mut queue = EventQueue::default();
        queue.push(TelemetryEvent::Performance(PerformanceEvent {
            metric_type: "fixture".to_string(),
            duration_ms: 1,
        }));
        let queue = Mutex::new(queue);

        purge_queue(Some(&queue), &queue_path).expect("purge initialized queue");
        assert!(!queue_path.exists());
        {
            let queue = queue.lock().expect("lock purged queue");
            assert!(queue.events.is_empty());
            assert_eq!(queue.events_since_persist, 0);
        }

        purge_queue(Some(&queue), &queue_path).expect("repeat queue purge");
    }

    #[test]
    fn telemetry_queue_purge_reports_the_path_on_failure() {
        let directory = tempfile::tempdir().expect("temp directory");
        let queue_path = directory.path().join("telemetry_queue.json");
        std::fs::create_dir(&queue_path).expect("create invalid queue fixture");

        let error = purge_queue_file(&queue_path).expect_err("directory must not purge as a file");
        assert!(
            error
                .to_string()
                .contains("Failed to delete telemetry queue")
        );
        assert!(
            error
                .to_string()
                .contains(&queue_path.display().to_string())
        );
    }

    #[cfg(unix)]
    #[serial_test::serial]
    #[test]
    fn opt_out_cache_fails_closed_when_config_becomes_symlink() {
        let dir = tempfile::TempDir::new().expect("isolated config dir");
        let config = dir.path().join("config.toml");
        let target = dir.path().join("target.toml");
        let check = || {
            settings_file_opts_out_at(&config, || {
                crate::config::Settings::read_config_file(&config)
                    .ok()
                    .flatten()
                    .and_then(|c| toml::from_str::<crate::config::Settings>(&c).ok())
                    .is_none_or(|s| !s.telemetry_enabled)
            })
        };

        std::fs::write(&config, "telemetry_enabled = true\n").expect("write regular config");
        assert!(!check(), "regular opt-in config should enable telemetry");

        std::fs::write(&target, "telemetry_enabled = true\n").expect("write target config");
        std::fs::remove_file(&config).expect("remove regular config");
        std::os::unix::fs::symlink(&target, &config).expect("replace config with symlink");
        assert!(
            check(),
            "symlinked config must bypass OPT_OUT_CACHE and fail closed"
        );
    }

    #[tokio::test]
    async fn poisoned_purge_fails_and_disabled_flush_is_noop() {
        handle_unlock_result(
            Err(std::io::Error::other("mock unlock failure")),
            std::path::Path::new("/tmp/test.lock"),
            "telemetry queue",
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let poisoned = std::sync::Arc::new(Mutex::new(EventQueue::default()));
        let poison_clone = std::sync::Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = poison_clone.lock().expect("acquire");
            panic!("poison queue mutex");
        })
        .join();
        assert!(purge_queue(Some(&poisoned), &dir.path().join("q.json")).is_err());

        flush_events_if(false).await;
    }

    #[test]
    fn purge_queue_waits_for_queue_lock_before_deleting_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let queue_path = dir.path().join("telemetry_queue.json");
        std::fs::write(&queue_path, b"queued").expect("write queue file");

        let lock = SiblingFileLock::acquire(&queue_path, "telemetry queue").expect("acquire lock");
        let path_for_thread = queue_path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = purge_queue(None, &path_for_thread);
            tx.send(result).expect("send purge result");
        });

        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "purge_queue must block while the sibling lockfile is held"
        );
        assert!(
            queue_path.exists(),
            "queue file must remain until lock is released"
        );

        drop(lock);
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("purge_queue should complete once lock is released")
            .expect("purge_queue should succeed");
        worker.join().expect("join purge thread");
        assert!(!queue_path.exists());
    }

    #[test]
    fn full_5000_event_queue_exceeds_env_cap_and_still_loads() {
        let dir = tempfile::tempdir().expect("temp dir");
        let queue_path = dir.path().join("telemetry_queue.json");
        let events: Vec<TelemetryEvent> = (0..MAX_QUEUE_SIZE)
            .map(|index| {
                TelemetryEvent::Command(CommandEvent {
                    command: format!(
                        "package-command-with-extended-telemetry-metadata-payload-{index:04}-0123456789abcdef0123456789abcdef"
                    ),
                    duration_ms: index as u64,
                    success: true,
                    backend: Some(
                        "arch-linux-alpm-native-backend-with-extended-descriptor-0123456789abcdef"
                            .to_string(),
                    ),
                })
            })
            .collect();
        let persisted = PersistedEventQueue {
            format_version: QUEUE_FORMAT_VERSION,
            events,
        };
        let bytes = serde_json::to_vec(&persisted).expect("serialize 5000-event queue");
        assert!(bytes.len() as u64 > 1024 * 1024);
        std::fs::write(&queue_path, bytes).expect("write 5000-event queue");

        let loaded = EventQueue::load_from(&queue_path).expect("5000-event queue must load");
        assert_eq!(loaded.events.len(), MAX_QUEUE_SIZE);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn queue_session_save_flush_and_load_errors_are_covered() {
        let dir = tempfile::tempdir().expect("temp data dir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");

        // ENOTDIR error during stat hits load_versioned_json non-NotFound error branch.
        let nested_err = load_versioned_json::<PersistedEventQueue>(
            &blocker.join("child.json"),
            "telemetry queue",
            QUEUE_FORMAT_VERSION,
            1024,
            |q| q.format_version,
        );
        assert!(nested_err.is_err());

        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_TELEMETRY", Some(std::ffi::OsStr::new("on"))),
                ("OMG_DISABLE_TELEMETRY", None),
                ("OMG_TEST_MODE", None),
            ],
            || {
                let mut queue = EventQueue::default();
                queue.push(TelemetryEvent::Command(CommandEvent {
                    command: "info".to_string(),
                    duration_ms: 5,
                    success: true,
                    backend: None,
                }));
                queue.save().expect("save telemetry queue");
                let mut session = TelemetrySession::default();
                session.save().expect("save telemetry session");
            },
        );

        let make_queue = || {
            let mut q = EventQueue::default();
            q.push(TelemetryEvent::Command(CommandEvent {
                command: "status".to_string(),
                duration_ms: 1,
                success: true,
                backend: None,
            }));
            Mutex::new(q)
        };

        // Opt-out during Ok flush clears queue.
        let q_ok = make_queue();
        flush_queue(&q_ok, |_| async { Ok(()) }, || false).await;
        assert!(q_ok.lock().expect("lock").events.is_empty());

        // Opt-out during Err flush clears queue.
        let q_err = make_queue();
        flush_queue(
            &q_err,
            |_| async { Err(anyhow::anyhow!("offline")) },
            || false,
        )
        .await;
        assert!(q_err.lock().expect("lock").events.is_empty());

        // Enabled Err flush preserves queue via isolated path (never mutating host state).
        let q_keep = make_queue();
        let isolated_queue_path = dir.path().join("flush_keep_queue.json");
        flush_queue_at(
            &q_keep,
            Some(isolated_queue_path.clone()),
            |_| async { Err(anyhow::anyhow!("offline")) },
            || true,
        )
        .await;
        assert_eq!(q_keep.lock().expect("lock").events.len(), 1);
        let persisted = EventQueue::load_from(&isolated_queue_path).expect("load persisted queue");
        assert_eq!(persisted.events.len(), 1);
    }

    #[tokio::test]
    async fn concurrent_queue_saves_and_flushes_merge_without_clobbering() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("telemetry_queue.json");

        // Two independent processes start with empty queues and save concurrently.
        let mut proc_a = EventQueue::default();
        let mut proc_b = EventQueue::default();
        proc_a.push(overlap_event(1));
        proc_b.push(overlap_event(2));
        proc_a.save_to(&path).expect("proc A save");
        proc_b.save_to(&path).expect("proc B save");

        // Saving proc_a again with a new event must not duplicate event 1.
        proc_a.push(overlap_event(3));
        proc_a.save_to(&path).expect("proc A second save");

        let on_disk = EventQueue::load_from(&path).expect("load merged queue");
        assert_eq!(overlap_event_ids(&on_disk.snapshot()), vec![1, 2, 3]);

        // Process A flushes its events (1 and 3); Process B's event (2) must survive on disk.
        let proc_a_mutex = Mutex::new(proc_a);
        flush_queue_at(
            &proc_a_mutex,
            Some(path.clone()),
            |_| async { Ok(()) },
            || true,
        )
        .await;
        assert!(proc_a_mutex.lock().expect("lock").events.is_empty());

        let after_flush = EventQueue::load_from(&path).expect("load post-flush queue");
        assert_eq!(overlap_event_ids(&after_flush.snapshot()), vec![2]);
    }

    #[test]
    fn queue_and_session_needs_persist_and_record_activity() {
        let now = jiff::Timestamp::now().as_second();
        let mut queue = EventQueue {
            last_persist: now,
            ..EventQueue::default()
        };
        assert!(!queue.needs_persist());
        for i in 0..PERSIST_EVERY_N_EVENTS {
            queue.push(overlap_event(u64::from(i)));
        }
        assert!(queue.needs_persist());
        queue.events_since_persist = 0;
        queue.last_persist = now - PERSIST_INTERVAL_SECS - 1;
        assert!(queue.needs_persist());

        let mut session = TelemetrySession::new();
        assert!(!session.needs_persist());
        for _ in 0..PERSIST_EVERY_N_EVENTS {
            session.record_activity();
        }
        assert_eq!(
            session.commands_run.load(Ordering::Relaxed),
            PERSIST_EVERY_N_EVENTS
        );
        assert!(session.needs_persist());
        session.persist_counter = 0;
        session.last_persist = now - PERSIST_INTERVAL_SECS - 1;
        assert!(session.needs_persist());
    }

    #[test]
    fn persist_queue_delta_handles_noop_malformed_and_overflow() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("telemetry_queue.json");

        persist_queue_delta(&path, &[], &[]).expect("empty delta is a no-op");
        assert!(!path.exists());

        std::fs::write(&path, b"{malformed").expect("write malformed queue");
        assert!(persist_queue_delta(&path, &[], &[overlap_event(1)]).is_err());
        std::fs::remove_file(&path).expect("remove malformed queue");

        let overflow: Vec<TelemetryEvent> = (0..(MAX_QUEUE_SIZE as u64 + 5))
            .map(overlap_event)
            .collect();
        persist_queue_delta(&path, &[], &overflow).expect("persist capped queue");
        let loaded = EventQueue::load_from(&path).expect("load capped queue");
        assert_eq!(loaded.events.len(), MAX_QUEUE_SIZE);
        assert_eq!(overlap_event_ids(&loaded.snapshot())[0], 5);
    }

    #[cfg(unix)]
    #[test]
    fn sibling_file_lock_rejects_fifo_hardlink_and_parent_traversal() {
        let dir = tempfile::tempdir().expect("temp dir");

        let fifo = dir.path().join("queue.lock");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("create fifo");
        let fifo_err = SiblingFileLock::open_and_lock(&fifo, "telemetry queue")
            .err()
            .expect("fifo lock must be rejected");
        assert!(fifo_err.to_string().contains("not a regular file"));

        let target = dir.path().join("target.lock");
        let hardlink = dir.path().join("hardlink.lock");
        std::fs::write(&target, b"").expect("create target");
        std::fs::hard_link(&target, &hardlink).expect("create hardlink");
        let link_err = SiblingFileLock::open_and_lock(&hardlink, "telemetry queue")
            .err()
            .expect("hardlinked lock must be rejected");
        assert!(link_err.to_string().contains("exactly one link"));

        let traversal_err = SiblingFileLock::acquire_anchored(
            std::path::Path::new("../escape.lock"),
            "telemetry queue",
        )
        .err()
        .expect("parent traversal must be rejected");
        assert!(
            traversal_err
                .to_string()
                .contains("must not traverse parent directories")
        );
    }

    #[serial_test::serial]
    #[test]
    fn record_session_activity_and_default_path_flush_work() {
        let dir = tempfile::tempdir().expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("set private dir permissions");
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                record_session_activity();

                let mut queue = EventQueue::default();
                queue.push(overlap_event(42));
                let queue = Mutex::new(queue);
                runtime.block_on(flush_queue(
                    &queue,
                    |_| async { Err(anyhow::anyhow!("offline")) },
                    || true,
                ));
            },
        );
        let saved = EventQueue::load_from(&dir.path().join("telemetry_queue.json"))
            .expect("load saved queue from default path");
        assert_eq!(overlap_event_ids(&saved.snapshot()), vec![42]);
    }

    #[tokio::test]
    async fn flush_queue_at_covers_poison_noop_and_persist_errors() {
        let dir = tempfile::tempdir().expect("temp dir");

        // Unpersisted event confirmed sent: removed from memory, nothing to write on disk.
        let mut noop_q = EventQueue::default();
        noop_q.push(overlap_event(1));
        let noop_q = Mutex::new(noop_q);
        flush_queue_at(
            &noop_q,
            Some(dir.path().join("unused.json")),
            |_| async { Ok(()) },
            || true,
        )
        .await;
        assert!(noop_q.lock().expect("noop queue lock").events.is_empty());
        assert!(!dir.path().join("unused.json").exists());

        // Poisoned queue lock after Ok send and after Err send.
        for succeed in [true, false] {
            let mut q = EventQueue::default();
            q.push(overlap_event(2));
            let q = Arc::new(Mutex::new(q));
            let q_poison = Arc::clone(&q);
            flush_queue_at(
                &q,
                Some(dir.path().join("poison.json")),
                |_| async move {
                    let join_result = std::thread::spawn(move || {
                        let _guard = q_poison.lock().expect("lock to poison");
                        panic!("poison queue during flush");
                    })
                    .join();
                    assert!(
                        join_result.is_err(),
                        "helper thread must panic to poison mutex"
                    );
                    if succeed {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("send failed"))
                    }
                },
                || true,
            )
            .await;
            assert!(q.is_poisoned(), "queue mutex must remain poisoned");
            assert!(
                !dir.path().join("poison.json").exists(),
                "poisoned queue must bail before persisting"
            );
            let retained = q
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot();
            assert_eq!(overlap_event_ids(&retained), vec![2]);
        }

        // Persist failure (ENOTDIR / unwritable parent) exercises Ok(Err(error)) warning path.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");
        let mut err_q = EventQueue::default();
        err_q.push(overlap_event(3));
        let err_q = Mutex::new(err_q);
        flush_queue_at(
            &err_q,
            Some(blocker.join("telemetry_queue.json")),
            |_| async { Err(anyhow::anyhow!("offline")) },
            || true,
        )
        .await;
        let unpersisted = {
            let guard = err_q.lock().expect("err queue lock");
            assert_eq!(overlap_event_ids(&guard.snapshot()), vec![3]);
            assert!(guard.persisted_snapshot().is_empty());
            let unpersisted = guard.unpersisted_snapshot();
            assert_eq!(overlap_event_ids(&unpersisted), vec![3]);
            unpersisted
        };
        assert_eq!(std::fs::read(&blocker).expect("blocker intact"), b"x");

        // JoinError exercises Err(join_error) warning path without marking events persisted.
        let join_err = tokio::task::spawn_blocking(|| -> Result<()> {
            panic!("simulated persist join error");
        })
        .await;
        assert!(join_err.is_err());
        handle_persist_result(
            &err_q,
            &unpersisted,
            "Failed to preserve telemetry queue after send failure",
            join_err,
        );
        let guard = err_q.lock().expect("err queue lock after join error");
        assert!(guard.persisted_snapshot().is_empty());
        assert_eq!(overlap_event_ids(&guard.unpersisted_snapshot()), vec![3]);
    }
}
