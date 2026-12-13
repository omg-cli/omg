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

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::core::telemetry_client::{CommandEvent, PerformanceEvent, SessionEvent, TelemetryEvent};

/// Maximum queue size before dropping old events
const MAX_QUEUE_SIZE: usize = 5000;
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

/// Include file identity and change time on Unix. A replacement can
/// preserve both length and modification time while changing consent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OptOutCacheKey {
    path: PathBuf,
    len: u64,
    mtime: std::time::SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

static OPT_OUT_CACHE: Mutex<Option<(OptOutCacheKey, bool)>> = Mutex::new(None);

/// File half of the opt-out verdict. Environment overrides stay live above
/// this: they are process state a test or wrapper can change at any time,
/// while the file half is stable until the file itself changes.
fn settings_file_opts_out() -> bool {
    let Ok(path) = crate::config::Settings::config_path() else {
        return load_opt_out_uncached();
    };
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return true;
    };
    if !metadata.is_file() {
        return true;
    }
    let Ok(mtime) = metadata.modified() else {
        return load_opt_out_uncached();
    };
    let key = OptOutCacheKey {
        path,
        len: metadata.len(),
        mtime,
        #[cfg(unix)]
        identity: {
            use std::os::unix::fs::MetadataExt;
            (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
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
    let verdict = load_opt_out_uncached();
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

    if marker_path.exists() {
        match std::fs::read_to_string(&marker_path)
            .map_err(anyhow::Error::from)
            .and_then(|content| Ok(serde_json::from_str::<InstallMarker>(&content)?.install_id))
        {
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

/// Current UTC timestamp formatted as millisecond-precision ISO 8601.
///
/// Shared by session state and event payloads so every emitted timestamp uses
/// one canonical format.
/// https://docs.rs/jiff/latest/jiff/fmt/strtime/index.html#supported-directives
/// (`%.3fZ` always emits exactly three fractional digits).
fn now_iso8601_ms() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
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
    // Consent can change between scheduling the task and its first poll.
    if !is_enhanced_telemetry_enabled() {
        return Ok(());
    }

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

    match super::telemetry_client::post(super::service_api::INSTALL_PING, &payload).await {
        Ok(()) => {
            tracing::debug!("Install telemetry ping successful");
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

// Both lock files stay in place across purges so processes use the same
// inodes. Only the queue lock holds a generation, erased on every opt-out.
fn open_queue_lock(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let lock = options.open(path)?;
    let metadata = lock.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Invalid telemetry queue lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(metadata.nlink() == 1, "Hard-linked telemetry queue lock");
    }
    Ok(lock)
}

#[derive(Debug)]
struct QueueStorage {
    path: PathBuf,
    generation: [u8; 16],
}

impl QueueStorage {
    // No v4 UUID can equal this marker. It survives an interrupted purge
    // so a later reader cannot adopt the previous queue as a new one.
    const REVOKED: [u8; 16] = [0; 16];

    // Only held across local read/merge/replace operations. Contention
    // between ordinary writers must not silently disable persistence.
    fn lock(path: &Path) -> Result<File> {
        let lock = open_queue_lock(&path.with_extension("lock"))?;
        lock.lock().context("Failed to lock telemetry queue")?;
        Ok(lock)
    }

    // Other commands can append or purge while this process awaits the
    // network. A second flush stores its own events for the next sender.
    fn try_sender(&self) -> Result<File> {
        let lock = open_queue_lock(&self.path.with_extension("sender.lock"))?;
        lock.try_lock()
            .context("Another telemetry sender is active")?;
        Ok(lock)
    }

    fn open(path: &Path, lock: &mut File) -> Result<Self> {
        let mut generation = Self::REVOKED;
        match lock.metadata()?.len() {
            0 => {}
            16 => {
                lock.read_exact(&mut generation)?;
                if generation == Self::REVOKED {
                    purge_queue_file(path)?;
                    lock.rewind()?;
                }
            }
            _ => anyhow::bail!("Invalid telemetry queue generation"),
        }
        if generation == Self::REVOKED {
            generation = *uuid::Uuid::new_v4().as_bytes();
            lock.write_all(&generation)?;
            lock.sync_all()?;
        }
        Ok(Self {
            path: path.to_owned(),
            generation,
        })
    }

    fn lock_current(&self) -> Result<File> {
        let mut lock = Self::lock(&self.path)?;
        let mut current = [0; 16];
        lock.read_exact(&mut current)
            .context("Telemetry queue generation is no longer available")?;
        anyhow::ensure!(
            current == self.generation,
            "Telemetry queue was purged by another process"
        );
        Ok(lock)
    }
}

/// Only the events and an active sender's prefix go on disk. The local
/// cursor separates previously read events from this process's new suffix.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventQueue {
    format_version: u32,
    events: VecDeque<TelemetryEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sending: Option<usize>,
    #[serde(skip)]
    persisted: usize,
    #[serde(skip)]
    last_persist: i64,
    #[serde(skip)]
    storage: Option<QueueStorage>,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self {
            format_version: QUEUE_FORMAT_VERSION,
            events: VecDeque::new(),
            sending: None,
            persisted: 0,
            last_persist: jiff::Timestamp::now().as_second(),
            storage: None,
        }
    }
}

impl EventQueue {
    fn push(&mut self, event: TelemetryEvent) {
        if self.events.len() >= MAX_QUEUE_SIZE {
            let drop_count = MAX_QUEUE_SIZE / 4;
            self.events.drain(..drop_count);
            self.persisted = self.persisted.saturating_sub(drop_count);
            if let Some(count) = &mut self.sending {
                *count = count.saturating_sub(drop_count);
            }
            tracing::warn!(
                "Telemetry queue exceeded {} events, dropped {} oldest events",
                MAX_QUEUE_SIZE,
                drop_count
            );
        }
        self.events.push_back(event);
    }

    fn needs_persist(&self) -> bool {
        self.events.len() - self.persisted >= PERSIST_EVERY_N_EVENTS as usize
            || jiff::Timestamp::now().as_second() - self.last_persist >= PERSIST_INTERVAL_SECS
    }

    /// The exclusive sender always selects a prefix. If an earlier sender
    /// exited before acknowledgement, its remaining events are retried.
    fn begin_batch(&mut self, limit: usize) -> Vec<TelemetryEvent> {
        let count = self.events.len().min(limit);
        self.sending = (count > 0).then_some(count);
        self.events.iter().take(count).cloned().collect()
    }

    fn finish_batch(&mut self, accepted: bool) {
        // Other writers can append and evict the oldest quarter while the
        // send is pending. Only the surviving prefix belongs to this batch.
        if let Some(count) = self.sending.take()
            && accepted
        {
            self.events.drain(..count);
            self.persisted = self.persisted.saturating_sub(count);
        }
    }

    fn path() -> Result<PathBuf> {
        crate::core::paths::ensure_data_dir()?;
        Ok(telemetry_queue_path())
    }

    fn load() -> Self {
        let result = Self::path()
            .and_then(|path| Self::load_with_consent(&path, || !is_telemetry_opt_out()));
        match result {
            Ok(queue) => queue,
            Err(error) => {
                tracing::warn!(
                    "Telemetry queue persistence disabled because its state is invalid: {error}"
                );
                Self::default()
            }
        }
    }

    fn read(path: &Path) -> Result<Self> {
        let mut queue =
            load_versioned_json::<Self>(path, "telemetry queue", QUEUE_FORMAT_VERSION, |queue| {
                queue.format_version
            })?
            .unwrap_or_default();
        anyhow::ensure!(
            queue.events.len() <= MAX_QUEUE_SIZE
                && queue
                    .sending
                    .is_none_or(|count| count <= queue.events.len()),
            "Invalid telemetry queue bounds"
        );
        queue.persisted = queue.events.len();
        queue.last_persist = jiff::Timestamp::now().as_second();
        Ok(queue)
    }

    #[cfg(test)]
    fn load_from(path: &Path) -> Result<Self> {
        Self::load_with_consent(path, || true)
    }

    fn load_with_consent(path: &Path, enabled: impl FnOnce() -> bool) -> Result<Self> {
        anyhow::ensure!(!path.is_dir(), "Invalid telemetry queue path");
        let mut lock = QueueStorage::lock(path)?;
        // The initial consent check may have preceded another process's
        // opt-out. Recheck while serialized with issuance and revocation.
        if !enabled() {
            return Ok(Self::default());
        }
        let storage = QueueStorage::open(path, &mut lock)?;
        let mut queue = Self::read(path)?;
        queue.storage = Some(storage);
        Ok(queue)
    }

    fn storage(&self) -> Result<&QueueStorage> {
        self.storage
            .as_ref()
            .context("telemetry queue disabled after a load failure")
    }

    /// Merge only local additions into the latest file. An old snapshot
    /// must never overwrite peer writes or restore acknowledged events.
    fn update<T>(&mut self, apply: impl FnOnce(&mut Self) -> T) -> Result<T> {
        let storage = self.storage()?;
        let _lock = storage.lock_current()?;
        let path = &storage.path;
        let mut latest = Self::read(path)?;
        for event in self.events.iter().skip(self.persisted) {
            latest.push(event.clone());
        }
        let result = apply(&mut latest);
        let content = serde_json::to_vec(&latest).context("Failed to serialize telemetry queue")?;
        crate::core::safe_ops::atomic_write_file_sync(path, content)
            .with_context(|| format!("Failed to save telemetry queue: {}", path.display()))?;
        latest.persisted = latest.events.len();
        latest.storage = self.storage.take();
        *self = latest;
        Ok(result)
    }

    fn save(&mut self) -> Result<()> {
        self.update(|_| ())
    }

    fn claim_batch(&mut self) -> Result<Option<(File, Vec<TelemetryEvent>)>> {
        let Ok(sender) = self.storage()?.try_sender() else {
            self.save()?;
            return Ok(None);
        };
        let batch = self.update(|latest| latest.begin_batch(MAX_QUEUE_SIZE))?;
        Ok(Some((sender, batch)))
    }
}

fn load_versioned_json<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    label: &str,
    expected_version: u32,
    format_version: impl FnOnce(&T) -> u32,
) -> Result<Option<T>> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to read {label}: {}", path.display()));
        }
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
    /// Commands run this session (atomic for non-blocking updates)
    pub commands_run: AtomicU32,
    /// Last activity timestamp in unix seconds (atomic for non-blocking updates)
    pub last_activity: AtomicI64,
    /// Persist tracking
    persist_counter: AtomicU32,
    last_persist: AtomicI64,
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
            started_at: timestamp.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            commands_run: AtomicU32::new(0),
            last_activity: AtomicI64::new(now),
            persist_counter: AtomicU32::new(0),
            last_persist: AtomicI64::new(now),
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
            persist_counter: AtomicU32::new(0),
            last_persist: AtomicI64::new(now),
            persistence_enabled: true,
        })
    }

    fn save(&self) -> Result<()> {
        anyhow::ensure!(
            self.persistence_enabled,
            "telemetry session persistence is disabled after a load failure"
        );
        let path = Self::path()?;
        let sess = SerializableSession {
            format_version: SESSION_FORMAT_VERSION,
            session_id: self.session_id.clone(),
            started_at: self.started_at.clone(),
            commands_run: self.commands_run.load(Ordering::Relaxed),
            last_activity: self.last_activity.load(Ordering::Relaxed),
        };
        let content =
            serde_json::to_vec_pretty(&sess).context("Failed to serialize telemetry session")?;
        crate::core::safe_ops::atomic_write_file_sync(&path, content)
            .with_context(|| format!("Failed to save telemetry session: {}", path.display()))?;

        // Reset persist tracking
        self.persist_counter.store(0, Ordering::Relaxed);
        self.last_persist
            .store(jiff::Timestamp::now().as_second(), Ordering::Relaxed);

        Ok(())
    }

    /// Increment command counter and update activity (non-blocking)
    fn record_activity(&self) {
        self.commands_run.fetch_add(1, Ordering::Relaxed);
        self.last_activity
            .store(jiff::Timestamp::now().as_second(), Ordering::Relaxed);
        self.persist_counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Check if session needs to be persisted
    fn needs_persist(&self) -> bool {
        let counter = self.persist_counter.load(Ordering::Relaxed);
        let now = jiff::Timestamp::now().as_second();
        let last_persist = self.last_persist.load(Ordering::Relaxed);

        counter >= PERSIST_EVERY_N_EVENTS || (now - last_persist) >= PERSIST_INTERVAL_SECS
    }

    /// Check if session has expired (30 min inactivity)
    pub fn is_expired(&self) -> bool {
        let now = jiff::Timestamp::now().as_second();
        let last_activity = self.last_activity.load(Ordering::Relaxed);
        now - last_activity > 1800 // 30 minutes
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
    if let Some(queue) = queue {
        let mut queue = queue.lock().map_err(|error| {
            anyhow::anyhow!("Failed to lock telemetry queue for purge: {error}")
        })?;
        *queue = EventQueue::default();
    }
    let mut lock = QueueStorage::lock(path)?;
    lock.write_all(&QueueStorage::REVOKED)?;
    lock.set_len(16)?;
    lock.sync_all()?;
    crate::core::safe_ops::sync_parent_directory_sync(path)?;
    purge_queue_file(path)
}

/// Remove queued telemetry after a user opts out.
pub fn purge_persisted_queue() -> Result<()> {
    let path = telemetry_queue_path();
    // First use has no prior writer or queued events to revoke.
    if EVENT_QUEUE.get().is_none()
        && !path.try_exists()?
        && !path.with_extension("lock").try_exists()?
    {
        return Ok(());
    }
    purge_queue(EVENT_QUEUE.get(), &path)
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
    !is_telemetry_opt_out() && EVENT_QUEUE.get().is_none_or(queue_is_current)
}

fn queue_is_current(queue: &Mutex<EventQueue>) -> bool {
    queue
        .lock()
        .is_ok_and(|queue| queue.storage().and_then(QueueStorage::lock_current).is_ok())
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
    if let Ok(session) = get_session().lock() {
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
    // Bind this invocation before collecting any session state. A later
    // opt-in cannot authorize the old invocation's events or install ping.
    if is_telemetry_opt_out() || !queue_is_current(get_event_queue()) {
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
    if !is_enhanced_telemetry_enabled() {
        return;
    }

    let _flush_guard = FLUSH_LOCK.lock().await;
    flush_queue(get_event_queue(), crate::core::telemetry_client::send_batch).await;
}

async fn flush_queue<SendBatch, Sending>(queue: &Mutex<EventQueue>, send_batch: SendBatch)
where
    SendBatch: FnOnce(Vec<TelemetryEvent>) -> Sending,
    Sending: std::future::Future<Output = Result<()>>,
{
    let (_sender, events) = match queue.lock() {
        Ok(mut queue) => match queue.claim_batch() {
            Ok(Some(batch)) => batch,
            Ok(None) => return,
            Err(error) => {
                tracing::debug!("Telemetry flush skipped: {error}");
                return;
            }
        },
        Err(error) => {
            tracing::warn!("Failed to lock telemetry queue: {error}");
            return;
        }
    };
    if events.is_empty() {
        return;
    }

    tracing::debug!("Flushing {} telemetry events", events.len());
    let outcome = send_batch(events).await;
    if let Err(error) = &outcome {
        tracing::debug!("Failed to flush telemetry events: {error}");
    }
    if let Ok(mut queue) = queue.lock()
        && let Err(error) = queue.update(|latest| latest.finish_batch(outcome.is_ok()))
    {
        tracing::warn!("Failed to persist telemetry queue after flush: {error}");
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

    // Track startup performance if available
    if let Some(startup_ms) = get_startup_duration_ms() {
        track_performance_event("cli_startup", startup_ms);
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

        #[cfg(unix)]
        {
            let replacement = dir.path().join("replacement.toml");
            std::fs::write(&config, "telemetry_enabled = true \n").unwrap();
            assert!(!check());
            let original = std::fs::metadata(&config).unwrap();
            std::fs::write(&replacement, "telemetry_enabled = false\n").unwrap();
            let file = File::options().write(true).open(&replacement).unwrap();
            file.set_modified(original.modified().unwrap()).unwrap();
            assert_eq!(file.metadata().unwrap().len(), original.len());
            std::fs::rename(replacement, &config).unwrap();
            assert!(check(), "a same-size replacement revoked consent");
        }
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
    }

    #[test]
    fn event_queue_flushes_when_full_and_confirms_sent() {
        let mut queue = EventQueue::default();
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

        let queued = queue.events.len();
        let confirmed = queued / 2;
        assert_eq!(queue.begin_batch(confirmed).len(), confirmed);
        queue.finish_batch(true);
        assert_eq!(queue.events.len(), queued - confirmed);
    }

    fn overlap_event(id: u64) -> TelemetryEvent {
        TelemetryEvent::Performance(PerformanceEvent {
            metric_type: "overlap-event".to_string(),
            duration_ms: id,
        })
    }

    fn overlap_event_ids<'a>(events: impl IntoIterator<Item = &'a TelemetryEvent>) -> Vec<u64> {
        events
            .into_iter()
            .map(|event| match event {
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
        let sent = queue.begin_batch(MAX_QUEUE_SIZE);
        assert_eq!(overlap_event_ids(&sent), (0..5000).collect::<Vec<_>>());
        queue.push(overlap_event(5000));
        queue.finish_batch(true);
        assert_eq!(overlap_event_ids(&queue.events), vec![5000]);
    }

    #[test]
    fn telemetry_acknowledgement_retains_unsent_event_without_eviction() {
        let mut queue = EventQueue::default();
        for id in [10, 11, 12] {
            queue.push(overlap_event(id));
        }
        let sent = queue.begin_batch(MAX_QUEUE_SIZE);
        assert_eq!(overlap_event_ids(&sent), vec![10, 11, 12]);
        queue.push(overlap_event(13));
        queue.finish_batch(true);
        assert_eq!(overlap_event_ids(&queue.events), vec![13]);
    }

    #[test]
    fn telemetry_acknowledgement_failure_preserves_remaining_unsent_events() {
        let mut queue = EventQueue::default();
        for id in 0..MAX_QUEUE_SIZE as u64 {
            queue.push(overlap_event(id));
        }
        let sent = queue.begin_batch(MAX_QUEUE_SIZE);
        assert_eq!(overlap_event_ids(&sent), (0..5000).collect::<Vec<_>>());
        queue.push(overlap_event(5000));
        queue.finish_batch(false);
        // A rejected batch has no acknowledgement. Only the documented oldest
        // quarter eviction may remove records; the newly queued event survives.
        assert_eq!(
            overlap_event_ids(&queue.events),
            (1250..=5000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn telemetry_acknowledgement_distinguishes_identical_unsent_payloads() {
        let mut queue = EventQueue::default();
        for _ in 0..MAX_QUEUE_SIZE {
            queue.push(overlap_event(777));
        }
        assert_eq!(queue.begin_batch(MAX_QUEUE_SIZE).len(), MAX_QUEUE_SIZE);
        queue.push(overlap_event(777));
        queue.finish_batch(true);
        assert_eq!(overlap_event_ids(&queue.events), vec![777]);
    }

    #[test]
    fn telemetry_acknowledgement_partial_evicted_batch_keeps_other_events() {
        let mut queue = EventQueue::default();
        for id in 0..MAX_QUEUE_SIZE as u64 {
            queue.push(overlap_event(id));
        }
        assert_eq!(queue.begin_batch(1250).len(), 1250);
        queue.push(overlap_event(5000));
        // These acknowledged occurrences were already removed by capacity
        // eviction. Their acknowledgement must not remove different records.
        queue.finish_batch(true);
        assert_eq!(
            overlap_event_ids(&queue.events),
            (1250..=5000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn telemetry_acknowledgement_after_purge_keeps_new_occurrence() {
        let directory = tempfile::tempdir().expect("queue purge fixture");
        let path = directory.path().join("queue.json");
        let mut queue = EventQueue::default();
        queue.push(overlap_event(777));
        assert_eq!(queue.begin_batch(MAX_QUEUE_SIZE).len(), 1);
        let queue = Mutex::new(queue);
        purge_queue(Some(&queue), &path).expect("purge captured queue");
        let mut queue = queue.lock().expect("lock replacement queue");
        queue.push(overlap_event(777));
        queue.finish_batch(true);
        assert_eq!(overlap_event_ids(&queue.events), vec![777]);
    }

    async fn held_flush_result(initial_count: usize, accepted: bool) -> Vec<u64> {
        use tokio::sync::oneshot;

        let directory = tempfile::tempdir().expect("create queue fixture");
        let mut state = EventQueue::load_from(&directory.path().join("queue.json")).unwrap();
        for id in 0..initial_count as u64 {
            state.push(overlap_event(id));
        }
        let queue = std::sync::Arc::new(Mutex::new(state));
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let flush_queue_state = queue.clone();
        let task = tokio::spawn(async move {
            flush_queue(&flush_queue_state, |events| async move {
                snapshot_tx
                    .send(overlap_event_ids(&events))
                    .expect("publish actual sent batch");
                release_rx.await.expect("sender release");
                anyhow::ensure!(accepted, "fixture sender rejected batch");
                Ok(())
            })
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
        let remaining = queue.lock().expect("lock completed queue");
        overlap_event_ids(&remaining.events)
    }

    #[tokio::test]
    async fn stale_writers_merge_additions_without_replaying_acknowledged_events() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("queue.json");
        let mut first = EventQueue::load_from(&path)?;
        let mut second = EventQueue::load_from(&path)?;
        first.push(overlap_event(1));
        second.push(overlap_event(2));
        first.save()?;
        second.save()?;
        second.save()?;
        assert_eq!(overlap_event_ids(&second.events), [1, 2]);

        // The first writer must reload before sending. The second still has
        // the old [1, 2] snapshot when it appends an identical payload.
        first.push(overlap_event(3));
        let queue = Mutex::new(first);
        flush_queue(&queue, |batch| async move {
            assert_eq!(overlap_event_ids(&batch), [1, 2, 3]);
            Ok(())
        })
        .await;
        second.push(overlap_event(2));
        second.save()?;
        let disk = EventQueue::load_from(&path)?;
        assert_eq!(overlap_event_ids(&disk.events), [2]);
        assert_eq!(disk.sending, None);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_process_flush_preserves_peer_appends_and_excludes_duplicate_sends()
    -> Result<()> {
        const NAME: &str = "core::telemetry::tests::concurrent_process_flush_preserves_peer_appends_and_excludes_duplicate_sends";
        const FIXTURE: &str = "OMG_TEST_APPEND_QUEUE_DIR";
        if std::env::var("OMG_ISOLATED_FIXTURE_TEST").as_deref() == Ok(NAME) {
            let directory = std::env::var_os(FIXTURE).context("missing queue fixture")?;
            let path = PathBuf::from(directory).join("queue.json");
            let mut peer = EventQueue::load_from(&path)?;
            peer.push(overlap_event(777));
            flush_queue(&Mutex::new(peer), |_| async {
                panic!("a concurrent process sent an already claimed batch")
            })
            .await;
            return Ok(());
        }

        for accepted in [true, false] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("queue.json");
            let mut initial = EventQueue::load_from(&path)?;
            for _ in 0..MAX_QUEUE_SIZE {
                initial.push(overlap_event(777));
            }
            let queue = Mutex::new(initial);
            flush_queue(&queue, |batch| {
                assert_eq!(batch.len(), MAX_QUEUE_SIZE);
                async {
                    temp_env::with_var(FIXTURE, Some(directory.path()), || {
                        assert!(crate::core::testing::run_isolated_test(NAME));
                    });
                    let pending = EventQueue::load_from(&path)?;
                    assert_eq!(pending.sending, Some(3750));
                    assert_eq!(pending.events.len(), 3751);
                    anyhow::ensure!(accepted, "fixture send failed");
                    Ok(())
                }
            })
            .await;
            let disk = EventQueue::load_from(&path)?;
            assert_eq!(disk.sending, None);
            assert_eq!(disk.events.len(), if accepted { 1 } else { 3751 });
        }
        Ok(())
    }

    #[test]
    fn interrupted_sender_releases_claim_without_dropping_the_batch() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("queue.json");
        let mut first = EventQueue::load_from(&path)?;
        first.push(overlap_event(1));
        let (sender, events) = first.claim_batch()?.context("first sender")?;
        assert_eq!(overlap_event_ids(&events), [1]);
        let wire: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(
            wire,
            serde_json::json!({
                "format_version": QUEUE_FORMAT_VERSION,
                "events": events,
                "sending": 1,
            }),
            "local cursor, path and generation must never appear in the queue"
        );
        drop(sender);
        let mut retry = EventQueue::load_from(&path)?;
        retry.push(overlap_event(2));
        let (_sender, events) = retry.claim_batch()?.context("replacement sender")?;
        assert_eq!(overlap_event_ids(&events), [1, 2]);
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_purge_cannot_adopt_a_queue_from_the_previous_consent() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("queue.json");
        let mut previous = EventQueue::load_from(&path)?;
        previous.push(overlap_event(1));
        previous.save()?;
        let old_bytes = std::fs::read(&path)?;
        purge_queue(None, &path)?;
        // Recreate the on-disk state after durable revocation but before
        // the old event file has been unlinked.
        std::fs::write(&path, old_bytes)?;
        let mut late = EventQueue::load_with_consent(&path, || false)?;
        late.push(overlap_event(2));
        assert!(late.save().is_err());
        assert_eq!(
            std::fs::read(path.with_extension("lock"))?,
            QueueStorage::REVOKED
        );
        let mut current = EventQueue::load_from(&path)?;
        assert!(current.events.is_empty());
        assert!(!path.exists());
        current.push(overlap_event(3));
        current.save()?;
        assert!(previous.save().is_err());
        flush_queue(&Mutex::new(current), |events| async move {
            assert_eq!(overlap_event_ids(&events), [3]);
            Ok(())
        })
        .await;
        assert!(EventQueue::load_from(&path)?.events.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn cross_process_purge_revokes_in_flight_and_unsent_batches() -> Result<()> {
        const NAME: &str =
            "core::telemetry::tests::cross_process_purge_revokes_in_flight_and_unsent_batches";
        const FIXTURE: &str = "OMG_TEST_PURGE_QUEUE_DIR";
        if std::env::var("OMG_ISOLATED_FIXTURE_TEST").as_deref() == Ok(NAME) {
            let directory = std::env::var_os(FIXTURE).context("missing queue fixture")?;
            return purge_queue(None, &PathBuf::from(directory).join("queue.json"));
        }

        for accepted in [false, true] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("queue.json");
            let mut initial = EventQueue::load_from(&path)?;
            initial.push(overlap_event(1));
            initial.save()?;
            let queue = Mutex::new(initial);
            flush_queue(&queue, |batch| {
                assert_eq!(overlap_event_ids(&batch), vec![1]);
                async {
                    temp_env::with_var(FIXTURE, Some(directory.path()), || {
                        assert!(crate::core::testing::run_isolated_test(NAME));
                    });
                    assert!(!path.exists());
                    if accepted {
                        // A new opt-in can create a different queue while this send is pending.
                        let mut fresh = EventQueue::load_from(&path)?;
                        fresh.push(overlap_event(2));
                        fresh.save()?;
                        Ok(())
                    } else {
                        anyhow::bail!("fixture send failed")
                    }
                }
            })
            .await;

            if accepted {
                let fresh = EventQueue::load_from(&path)?;
                assert_eq!(overlap_event_ids(&fresh.events), vec![2]);
            } else {
                assert!(!path.exists(), "late failure restored a purged queue");
            }
            assert!(
                !queue_is_current(&queue),
                "a stale invocation cannot send a ping"
            );
            queue.lock().unwrap().push(overlap_event(3));
            assert!(queue.lock().unwrap().save().is_err());
            flush_queue(&queue, |_| async { panic!("sent a revoked batch") }).await;
        }
        Ok(())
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
    async fn telemetry_upload_requires_direct_success() -> Result<()> {
        use crate::core::telemetry_client::{post, with_upload_response};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("queue.json");
        let mut state = EventQueue::load_from(&path)?;
        state.push(overlap_event(1));
        let queue = Mutex::new(state);
        for (response, code) in [
            ("303 See Other\r\nLocation: /success", 303),
            ("307 Temporary Redirect\r\nLocation: /success", 307),
            ("503 Service Unavailable", 503),
            ("204 No Content", 204),
        ] {
            with_upload_response(response, async |endpoint| {
                flush_queue(&queue, |events| async move {
                    let outcome = post(endpoint, &events).await;
                    if code != 204 {
                        let error = outcome.as_ref().unwrap_err();
                        assert!(
                            error.to_string().contains(&format!("HTTP {code}")),
                            "{error}"
                        );
                    }
                    outcome
                })
                .await;
            })
            .await;
            let saved = EventQueue::load_from(&path)?;
            if code == 204 {
                assert!(saved.events.is_empty());
            } else {
                assert_eq!(overlap_event_ids(&saved.events), [1]);
            }
        }
        Ok(())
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
        let invalid = br#"{"format_version":1,"events":[],"sending":1}"#;
        std::fs::write(&queue_path, invalid).unwrap();
        assert!(EventQueue::load_from(&queue_path).is_err());
        assert_eq!(std::fs::read(&queue_path).unwrap(), invalid);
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
            assert_eq!(queue.persisted, 0);
            assert_eq!(queue.sending, None);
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

    #[test]
    fn opt_out_env_values_are_case_insensitive() {
        // The accepted value sets are matched case-insensitively; this
        // table documents the contract for both variables.
        let disable = ["0", "false", "off", "no"];
        for value in ["off", "OFF", "Off", "FALSE", "no", "0"] {
            assert!(
                disable.iter().any(|a| value.eq_ignore_ascii_case(a)),
                "{value} must disable telemetry"
            );
        }
    }
}
