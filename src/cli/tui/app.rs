use crate::core::env::team::TeamStatus;
use crate::core::history::Transaction;
#[cfg(unix)]
use crate::daemon::protocol::StatusResult;
use anyhow::{Context, Result};
use crossterm::event::KeyCode;
use std::time::Instant;

static DIRECT_SEARCH_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn run_direct_search(
    search: impl std::future::Future<Output = Result<Vec<crate::package_managers::SyncPackage>>>
    + Send
    + 'static,
) -> Result<Vec<crate::package_managers::SyncPackage>> {
    let permit = DIRECT_SEARCH_GATE
        .acquire()
        .await
        .context("direct search gate closed")?;
    // A backend may continue native blocking work after its caller is dropped.
    // Retain admission in the worker until that operation actually completes.
    tokio::spawn(async move {
        let _permit = permit;
        search.await
    })
    .await
    .context("package search worker failed")?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard = 0,
    Packages,
    Runtimes,
    Security,
    Activity,
    Team,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationAction {
    InstallPackage(String),
    UpdateSystem,
    CleanCache,
    RemoveOrphans,
}

impl ConfirmationAction {
    pub fn title(&self) -> &'static str {
        match self {
            Self::InstallPackage(_) => "󰏗 Install Package",
            Self::UpdateSystem => "󰚰 Update System",
            Self::CleanCache => "󰃢 Clean Package Caches",
            Self::RemoveOrphans => "󰆴 Remove Orphans",
        }
    }

    pub fn prompt(&self) -> String {
        match self {
            Self::InstallPackage(package_name) => format!("Install {package_name}?"),
            Self::UpdateSystem => "Install all available package updates?".to_string(),
            Self::CleanCache => "Remove downloaded package caches?".to_string(),
            Self::RemoveOrphans => "Remove every orphaned package?".to_string(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CacheCleanRequest {
    orphans: bool,
    cache: bool,
    aur: bool,
    all: bool,
}

fn cache_clean_request(backend: crate::package_managers::Backend) -> Result<CacheCleanRequest> {
    use crate::package_managers::Backend;
    match backend {
        Backend::Arch | Backend::Fedora => Ok(CacheCleanRequest {
            orphans: false,
            cache: true,
            aur: false,
            all: false,
        }),
        Backend::Debian => {
            anyhow::bail!("Package cache cleanup is not supported on the APT backend")
        }
        Backend::MacOS => anyhow::bail!("Package cache cleanup is not implemented for Homebrew"),
        Backend::Mock => anyhow::bail!("Package cache cleanup is unavailable in test mode"),
    }
}

pub struct App {
    #[cfg(unix)]
    pub status: Option<StatusResult>,
    #[cfg(not(unix))]
    pub status: Option<()>,
    pub team_status: Option<TeamStatus>,
    pub(crate) team_status_is_remote: bool,
    pub history: Vec<Transaction>,
    pub(super) history_loaded: bool,
    pub(super) history_error: Option<String>,
    pub last_tick: Instant,
    pub(super) refresh_requested: bool,
    pub current_tab: Tab,
    pub selected_index: usize,
    pub pending_confirmation: Option<ConfirmationAction>,
    pub search_query: String,
    pub search_mode: bool,
    pub daemon_connected: bool,
    pub(crate) security_policy: Option<
        std::result::Result<
            crate::core::security::SecurityPolicy,
            crate::core::security::PolicyError,
        >,
    >,

    // Search results
    pub search_results: Vec<crate::package_managers::SyncPackage>,
    pub search_error: Option<String>,
    pub action_error: Option<String>,
    pub(super) action_summary: Option<String>,

    // System metrics
    pub system_metrics: SystemMetrics,

    // Last update time
    pub last_update: Instant,

    // Previous cumulative CPU sample (total, idle) used to compute an
    // instantaneous usage percentage instead of a since-boot average.
    pub prev_cpu_sample: Option<(u64, u64)>,

    // Usage stats
    pub usage_stats: crate::core::usage::UsageStats,

    /// True while a long-running action (update/install/clean/audit) is
    /// executing on a background task. Serializes actions so their results
    /// cannot interleave.
    pub action_in_flight: bool,

    /// Last time the search query was modified; used to debounce searches.
    pub last_query_change: Instant,

    /// Whether refresh may consult daemon, history, workspace, and license API
    /// adapters. Detached apps keep state-machine/render tests hermetic.
    pub(crate) external_refresh_enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SystemMetrics {
    pub cpu_usage: f32,
    pub memory_usage: f32,
    pub disk_usage: u64,
    pub disk_free: u64,
    pub network_rx: u64,
    pub network_tx: u64,
}

pub(super) enum LocalRefresh {
    SystemMetrics {
        metrics: SystemMetrics,
        cpu_sample: Option<(u64, u64)>,
    },
    SecurityPolicy(
        Box<
            std::result::Result<
                crate::core::security::SecurityPolicy,
                crate::core::security::PolicyError,
            >,
        >,
    ),
    LocalTeamStatus(Option<Box<TeamStatus>>),
}

impl App {
    fn initial(external_refresh_enabled: bool) -> Self {
        Self {
            status: None,
            team_status: None,
            team_status_is_remote: false,
            history: Vec::new(),
            history_loaded: !external_refresh_enabled,
            history_error: None,
            last_tick: Instant::now(),
            refresh_requested: false,
            current_tab: Tab::Dashboard,
            selected_index: 0,
            pending_confirmation: None,
            search_query: String::new(),
            search_mode: false,
            daemon_connected: false,
            security_policy: None,
            search_results: Vec::new(),
            search_error: None,
            action_error: None,
            action_summary: None,
            system_metrics: SystemMetrics::default(),
            last_update: Instant::now(),
            prev_cpu_sample: None,
            usage_stats: if external_refresh_enabled {
                crate::core::usage::UsageStats::load().unwrap_or_default()
            } else {
                crate::core::usage::UsageStats::default()
            },
            action_in_flight: false,
            last_query_change: Instant::now(),
            external_refresh_enabled,
        }
    }

    pub fn new() -> Result<Self> {
        Self::new_for_tab(Tab::Dashboard)
    }

    pub(super) fn new_for_tab(tab: Tab) -> Result<Self> {
        let mut app = Self::initial(true).with_tab(tab);
        app.refresh()?;
        Ok(app)
    }

    /// Construct the TUI state machine without reading host state or making
    /// network/daemon calls. A later explicit [`Self::refresh`] remains local.
    #[must_use]
    pub fn new_detached() -> Self {
        Self::initial(false)
    }

    #[must_use]
    pub fn with_tab(mut self, tab: Tab) -> Self {
        self.current_tab = tab;
        if self.external_refresh_enabled {
            match tab {
                Tab::Security if self.security_policy.is_none() => {
                    self.security_policy =
                        Some(crate::core::security::SecurityPolicy::load_default());
                }
                Tab::Team if self.team_status.is_none() => {
                    self.load_local_team_status();
                }
                _ => {}
            }
        }
        self
    }

    pub fn refresh(&mut self) -> Result<()> {
        if !self.external_refresh_enabled {
            return Ok(());
        }

        match self.current_tab {
            Tab::Dashboard => self.update_system_metrics(),
            Tab::Security => {
                self.security_policy = Some(crate::core::security::SecurityPolicy::load_default());
            }
            // Refresh local team state. Remote member data is fetched by the
            // event loop on a background task only while the Team tab is visible.
            Tab::Team => self.load_local_team_status(),
            Tab::Packages | Tab::Runtimes | Tab::Activity => {}
        }

        Ok(())
    }

    pub(super) fn request_refresh(&mut self) {
        self.refresh_requested = true;
        self.last_tick = Instant::now()
            .checked_sub(std::time::Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
    }

    pub(super) fn take_refresh_requested(&mut self) -> bool {
        std::mem::take(&mut self.refresh_requested)
    }

    pub(super) fn read_recent_history() -> Result<Vec<Transaction>> {
        crate::core::history::HistoryManager::load_recent_existing(50)
    }

    pub(super) fn activity_entries(&self) -> &[Transaction] {
        &self.history[..self.history.len().min(20)]
    }

    pub(super) fn apply_history(&mut self, history: Vec<Transaction>) {
        self.history = history;
        self.history_loaded = true;
        self.history_error = None;
        if self.current_tab == Tab::Activity {
            self.selected_index = self
                .selected_index
                .min(self.activity_entries().len().saturating_sub(1));
        }
    }

    pub(super) fn apply_history_error(&mut self, error: String) {
        self.history_loaded = false;
        self.history_error = Some(error);
    }

    #[cfg(unix)]
    pub(crate) async fn fetch_daemon_status() -> (bool, Option<StatusResult>) {
        #[cfg(feature = "fedora")]
        if crate::cli::packages::uses_fedora_status() {
            let (connected, status) = crate::cli::packages::fedora_status_with_daemon().await;
            return (connected, status.ok());
        }
        let Ok(mut client) = crate::core::client::DaemonClient::connect().await else {
            return (false, None);
        };
        let status = match client
            .call(crate::daemon::protocol::Request::Status { id: 0 })
            .await
        {
            Ok(crate::daemon::protocol::ResponseResult::Status(status)) => Some(status),
            _ => None,
        };
        (true, status)
    }

    #[cfg(unix)]
    pub(crate) fn apply_daemon_status(&mut self, connected: bool, status: Option<StatusResult>) {
        self.daemon_connected = connected;
        self.status = status;
    }

    fn read_local_team_status() -> Option<TeamStatus> {
        let cwd = std::env::current_dir().ok()?;
        Self::read_local_team_status_in(&cwd)
    }

    fn read_local_team_status_in(dir: &std::path::Path) -> Option<TeamStatus> {
        let workspace = crate::core::env::team::TeamWorkspace::new(dir).ok()?;
        if !workspace.is_team_workspace() {
            return None;
        }
        workspace.load_status().ok()
    }

    fn apply_local_team_status(&mut self, status: Option<TeamStatus>) {
        if let Some(status) = status {
            self.team_status = Some(status);
            self.team_status_is_remote = false;
        }
    }

    fn load_local_team_status(&mut self) {
        self.apply_local_team_status(Self::read_local_team_status());
    }

    pub(crate) async fn fetch_remote_team_status() -> Option<TeamStatus> {
        Self::fetch_remote_team_status_with(
            crate::core::license::load_license,
            crate::core::license::StoredLicense::is_token_valid,
            crate::core::license::fetch_team_members,
        )
        .await
    }

    async fn fetch_remote_team_status_with<F, Fut>(
        load_license: impl FnOnce() -> Option<crate::core::license::StoredLicense>,
        is_valid: impl FnOnce(&crate::core::license::StoredLicense) -> bool,
        fetch_members: F,
    ) -> Option<TeamStatus>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<crate::core::license::TeamMember>>>,
    {
        let license = load_license()?;
        if !is_valid(&license) {
            return None;
        }
        let members = fetch_members().await.ok()?;
        Some(crate::core::env::team::TeamStatus {
            format_version: crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig {
                team_id: "fleet".to_string(),
                name: format!("{} Fleet", license.customer.as_deref().unwrap_or("Your")),
                ..Default::default()
            },
            lock_hash: String::new(),
            members: members
                .into_iter()
                .map(|member| crate::core::env::team::TeamMember {
                    id: member.machine_id,
                    name: member.hostname.unwrap_or_else(|| "Unknown".to_string()),
                    env_hash: String::new(),
                    last_sync: crate::cli::parse_timestamp_opt(&member.last_seen_at).unwrap_or(0),
                    // Fleet presence alone does not verify environment lock parity.
                    in_sync: false,
                    drift_summary: Some(Self::fleet_member_drift_summary(member.is_active)),
                })
                .collect(),
            updated_at: jiff::Timestamp::now().as_second(),
        })
    }

    fn fleet_member_drift_summary(is_active: bool) -> String {
        if is_active {
            "Active (env unverified)".to_string()
        } else {
            "Inactive".to_string()
        }
    }

    pub(super) fn collect_system_metrics(
        mut prev_cpu_sample: Option<(u64, u64)>,
    ) -> (SystemMetrics, Option<(u64, u64)>) {
        // A single /proc/stat read yields a since-boot average, so CPU usage
        // must be derived from consecutive cumulative samples.
        let cpu_usage = Self::cpu_usage_delta(&mut prev_cpu_sample, Self::sample_cpu_totals());
        let (disk_usage, disk_free) = Self::get_disk_usage_sync();
        let (network_rx, network_tx) = Self::get_network_stats();

        let metrics = SystemMetrics {
            cpu_usage,
            memory_usage: Self::get_memory_usage(),
            disk_usage,
            disk_free,
            network_rx,
            network_tx,
        };
        (metrics, prev_cpu_sample)
    }

    pub(super) fn apply_system_metrics(
        &mut self,
        metrics: SystemMetrics,
        cpu_sample: Option<(u64, u64)>,
    ) {
        self.prev_cpu_sample = cpu_sample;
        self.system_metrics = metrics;
        self.last_update = Instant::now();
    }

    pub(super) fn collect_local_refresh(
        tab: Tab,
        prev_cpu_sample: Option<(u64, u64)>,
    ) -> Option<LocalRefresh> {
        match tab {
            Tab::Dashboard => {
                let (metrics, cpu_sample) = Self::collect_system_metrics(prev_cpu_sample);
                Some(LocalRefresh::SystemMetrics {
                    metrics,
                    cpu_sample,
                })
            }
            Tab::Security => Some(LocalRefresh::SecurityPolicy(Box::new(
                crate::core::security::SecurityPolicy::load_default(),
            ))),
            Tab::Team => Some(LocalRefresh::LocalTeamStatus(
                Self::read_local_team_status().map(Box::new),
            )),
            Tab::Packages | Tab::Runtimes | Tab::Activity => None,
        }
    }

    pub(super) fn apply_local_refresh(&mut self, update: LocalRefresh) {
        match update {
            LocalRefresh::SystemMetrics {
                metrics,
                cpu_sample,
            } => self.apply_system_metrics(metrics, cpu_sample),
            LocalRefresh::SecurityPolicy(policy) => {
                self.security_policy = Some(*policy);
            }
            LocalRefresh::LocalTeamStatus(status) => {
                self.apply_local_team_status(status.map(|status| *status));
            }
        }
    }

    fn update_system_metrics(&mut self) {
        let (metrics, cpu_sample) = Self::collect_system_metrics(self.prev_cpu_sample);
        self.apply_system_metrics(metrics, cpu_sample);
    }

    /// Read the cumulative `cpu` line of `/proc/stat` as `(total, idle)`.
    fn sample_cpu_totals() -> Option<(u64, u64)> {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let line = stat.lines().next()?;
        let mut fields = line.split_whitespace();
        if fields.next()? != "cpu" {
            return None;
        }

        let mut total = 0u64;
        let mut idle = None;
        for (index, field) in fields.enumerate() {
            let value = field.parse::<u64>().ok()?;
            total = total.checked_add(value)?;
            if index == 3 {
                idle = Some(value);
            }
        }
        Some((total, idle?))
    }

    /// Usage percent since the previous sample; the very first sample only
    /// establishes the baseline and reports the previous reading.
    fn cpu_usage_delta(previous: &mut Option<(u64, u64)>, sample: Option<(u64, u64)>) -> f32 {
        let Some(sample) = sample else {
            return 0.0;
        };
        let usage = match *previous {
            Some((prev_total, prev_idle)) => {
                let d_total = sample.0.saturating_sub(prev_total);
                let d_idle = sample.1.saturating_sub(prev_idle);
                if d_total > 0 {
                    d_total.saturating_sub(d_idle) as f32 / d_total as f32 * 100.0
                } else {
                    0.0
                }
            }
            None => 0.0,
        };
        *previous = Some(sample);
        usage
    }

    fn get_memory_usage() -> f32 {
        // Read /proc/meminfo for memory usage
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            let mut total = 0u64;
            let mut available = 0u64;

            for line in meminfo.lines() {
                if line.starts_with("MemTotal:") {
                    if let Some(kb) = line.split_whitespace().nth(1) {
                        total = kb.parse().unwrap_or(0);
                    }
                } else if line.starts_with("MemAvailable:")
                    && let Some(kb) = line.split_whitespace().nth(1)
                {
                    available = kb.parse().unwrap_or(0);
                }
            }

            if total > 0 {
                return (total.saturating_sub(available) as f32 / total as f32) * 100.0;
            }
        }
        0.0
    }

    #[cfg(any(unix, test))]
    fn disk_usage_kib(f_frsize: u64, f_bsize: u64, f_blocks: u64, f_bfree: u64) -> (u64, u64) {
        let block_size = u128::from(if f_frsize > 0 { f_frsize } else { f_bsize });
        let used_blocks = u128::from(f_blocks.saturating_sub(f_bfree));
        let free_blocks = u128::from(f_bfree);
        let used = u64::try_from(used_blocks.saturating_mul(block_size) / 1024).unwrap_or(u64::MAX);
        let free = u64::try_from(free_blocks.saturating_mul(block_size) / 1024).unwrap_or(u64::MAX);
        (used, free)
    }

    fn get_disk_usage_sync() -> (u64, u64) {
        #[cfg(unix)]
        {
            // Use rustix for safe statvfs
            if let Ok(stat) = rustix::fs::statvfs("/") {
                return Self::disk_usage_kib(
                    stat.f_frsize,
                    stat.f_bsize,
                    stat.f_blocks,
                    stat.f_bfree,
                );
            }
        }
        (0, 0)
    }

    fn parse_netdev_stats(netdev: &str) -> (u64, u64) {
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;

        for line in netdev.lines().skip(2) {
            let Some((iface, stats)) = line.split_once(':') else {
                continue;
            };
            if iface.trim() == "lo" {
                continue;
            }
            let mut fields = stats.split_whitespace();
            let (Some(rx), Some(tx)) = (fields.next(), fields.nth(7)) else {
                continue;
            };
            if let (Ok(rx), Ok(tx)) = (rx.parse::<u64>(), tx.parse::<u64>()) {
                total_rx = total_rx.saturating_add(rx);
                total_tx = total_tx.saturating_add(tx);
            }
        }

        (total_rx, total_tx)
    }

    fn get_network_stats() -> (u64, u64) {
        // Read /proc/net/dev for network stats
        std::fs::read_to_string("/proc/net/dev")
            .map_or((0, 0), |netdev| Self::parse_netdev_stats(&netdev))
    }

    pub async fn search_packages(query: &str) -> Result<Vec<crate::package_managers::SyncPackage>> {
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let repo = crate::package_managers::resolve_backend()
            .ok()
            .and_then(crate::cli::packages::common::dnf_search_label)
            .unwrap_or("official");

        #[cfg(unix)]
        if let Ok(mut client) = crate::core::client::DaemonClient::connect().await
            && let Ok(crate::daemon::protocol::ResponseResult::Search(res)) = client
                .call(crate::daemon::protocol::Request::Search {
                    id: 0,
                    query: query.to_string(),
                    limit: Some(50),
                })
                .await
        {
            return Ok(res
                .packages
                .into_iter()
                .map(|package| crate::package_managers::SyncPackage {
                    name: package.name,
                    version: crate::package_managers::parse_version_or_zero(&package.version),
                    description: package.description,
                    repo: repo.to_owned(),
                    download_size: 0,
                    installed: false,
                })
                .collect());
        }

        let query = query.to_owned();
        run_direct_search(async move { Self::search_packages_direct_async(&query, repo).await })
            .await
    }

    async fn search_packages_direct_async(
        query: &str,
        repo: &str,
    ) -> Result<Vec<crate::package_managers::SyncPackage>> {
        let backend = crate::package_managers::get_package_manager()?;
        Ok(backend
            .search_quietly(query)
            .await
            .context("Failed to search packages")?
            .into_iter()
            .map(|package| crate::package_managers::SyncPackage {
                name: package.name,
                version: package.version,
                description: package.description,
                repo: repo.to_owned(),
                download_size: 0,
                installed: package.installed,
            })
            .collect())
    }

    // Long-running actions are associated functions (they never read model
    // state) so the event loop can spawn them without borrowing the model.
    pub async fn install_package(package_name: &str) -> Result<()> {
        let packages = vec![package_name.to_string()];
        crate::cli::packages::install(&packages, true, false, false).await
    }

    pub async fn update_system() -> Result<()> {
        crate::cli::packages::update(false, true, false, false, false).await
    }

    pub async fn clean_cache() -> Result<()> {
        // TUI button press is the confirmation; skip the CLI prompt.
        let request = cache_clean_request(crate::package_managers::resolve_backend()?)?;
        crate::cli::packages::clean(
            request.orphans,
            request.cache,
            request.aur,
            request.all,
            false,
            true,
        )
        .await
    }

    pub async fn remove_orphans() -> Result<()> {
        crate::cli::packages::clean(true, false, false, false, false, true).await
    }

    pub async fn run_security_audit() -> Result<usize> {
        let audit = crate::cli::security::security_audit_result().await?;
        Self::audit_findings(&audit)
    }

    fn audit_findings(audit: &crate::core::security::scan::SecurityAuditResult) -> Result<usize> {
        if let Some(warning) = crate::cli::security::audit_coverage_warning(&audit.coverage) {
            // The one-line status bar clips the detailed coverage warning.
            anyhow::bail!(
                "Reported findings: {}. Coverage incomplete. {warning}",
                audit.total_vulnerabilities
            );
        }
        Ok(audit.total_vulnerabilities)
    }

    /// Whether pressing Enter should open the install-confirmation popup.
    /// Pure decision helper; the event loop performs the actual install only
    /// after the popup is confirmed with a second Enter.
    pub fn enter_requests_confirmation(&self) -> bool {
        !self.search_mode
            && self.current_tab == Tab::Packages
            && !self.search_results.is_empty()
            && self.pending_confirmation.is_none()
    }

    pub fn request_confirmation(&mut self, action: ConfirmationAction) {
        if self.action_in_flight {
            self.action_error = Some("another action is already running".to_string());
            return;
        }
        self.pending_confirmation = Some(action);
    }

    pub fn take_confirmation(&mut self) -> Option<ConfirmationAction> {
        self.pending_confirmation.take()
    }

    /// Switch tabs, resetting transient list/search state so a stale
    /// selection or armed search mode cannot leak across tabs.
    pub fn switch_tab(&mut self, tab: Tab) {
        let entering_tab = self.current_tab != tab;
        self.current_tab = tab;
        self.selected_index = 0;
        self.search_mode = false;
        self.pending_confirmation = None;
        if entering_tab && self.external_refresh_enabled {
            match tab {
                Tab::Dashboard => self.update_system_metrics(),
                Tab::Security => {
                    self.security_policy =
                        Some(crate::core::security::SecurityPolicy::load_default());
                }
                Tab::Team => self.load_local_team_status(),
                Tab::Packages | Tab::Runtimes | Tab::Activity => {}
            }
        }
    }

    /// Record a search-query mutation and invalidate results for the old query.
    pub fn note_query_change(&mut self) {
        self.last_query_change = Instant::now();
        self.search_results.clear();
        self.search_error = None;
        self.selected_index = 0;
    }

    pub fn tick(&mut self) -> Result<()> {
        if self.last_tick.elapsed() >= std::time::Duration::from_secs(5) {
            self.refresh()?;
            self.last_tick = Instant::now();
        }

        // Update metrics more frequently
        if self.external_refresh_enabled
            && self.current_tab == Tab::Dashboard
            && self.last_update.elapsed() >= std::time::Duration::from_secs(1)
        {
            self.update_system_metrics();
        }

        Ok(())
    }

    pub fn handle_key(&mut self, key: KeyCode) {
        // While typing a query, every key belongs to the search input.
        // Navigation, refresh, and tab shortcuts must not fire mid-typing.
        if self.search_mode {
            match key {
                KeyCode::Esc => {
                    // Cancel: discard the query so the main loop cannot
                    // mistake a cancelled search for a committed one.
                    self.search_mode = false;
                    self.search_query.clear();
                    self.note_query_change();
                }
                KeyCode::Enter => {
                    self.search_mode = false;
                    // Search will be triggered in the main loop
                }
                KeyCode::Backspace if !self.search_query.is_empty() => {
                    self.search_query.pop();
                    self.note_query_change();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.note_query_change();
                }
                _ => {}
            }
            return;
        }

        match key {
            // Navigation. Quit is handled by the main loop (which restores the
            // terminal); an abrupt `process::exit` here would skip cleanup.
            KeyCode::Char('r') => {
                self.request_refresh();
            }

            // Tab switching
            KeyCode::Char('1') => self.switch_tab(Tab::Dashboard),
            KeyCode::Char('2') => self.switch_tab(Tab::Packages),
            KeyCode::Char('3') => self.switch_tab(Tab::Runtimes),
            KeyCode::Char('4') => self.switch_tab(Tab::Security),
            KeyCode::Char('5') => self.switch_tab(Tab::Activity),
            KeyCode::Char('6') => self.switch_tab(Tab::Team),

            // List navigation
            KeyCode::Up | KeyCode::Char('k') if self.selected_index > 0 => {
                self.selected_index -= 1;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let max = match self.current_tab {
                    Tab::Packages => self.search_results.len().saturating_sub(1),
                    Tab::Activity => self.activity_entries().len().saturating_sub(1),
                    _ => 0,
                };
                if self.selected_index < max {
                    self.selected_index += 1;
                }
            }

            // Search
            KeyCode::Char('/') if self.current_tab == Tab::Packages => {
                self.search_mode = true;
                self.search_query.clear();
                self.note_query_change();
            }
            KeyCode::Esc => {
                self.pending_confirmation = None;
            }
            KeyCode::Enter => {
                if self.enter_requests_confirmation()
                    && let Some(package) = self.search_results.get(self.selected_index)
                {
                    let name = package.name.clone();
                    self.request_confirmation(ConfirmationAction::InstallPackage(name));
                }
            }

            // Tab switching with arrow keys
            KeyCode::Tab => {
                let next = match self.current_tab {
                    Tab::Dashboard => Tab::Packages,
                    Tab::Packages => Tab::Runtimes,
                    Tab::Runtimes => Tab::Security,
                    Tab::Security => Tab::Activity,
                    Tab::Activity => Tab::Team,
                    Tab::Team => Tab::Dashboard,
                };
                self.switch_tab(next);
            }
            KeyCode::BackTab => {
                let prev = match self.current_tab {
                    Tab::Dashboard => Tab::Team,
                    Tab::Team => Tab::Activity,
                    Tab::Activity => Tab::Security,
                    Tab::Security => Tab::Runtimes,
                    Tab::Runtimes => Tab::Packages,
                    Tab::Packages => Tab::Dashboard,
                };
                self.switch_tab(prev);
            }

            _ => {}
        }
    }

    pub fn get_total_packages(&self) -> usize {
        #[cfg(unix)]
        return self.status.as_ref().map_or(0, |s| s.total_packages);
        #[cfg(not(unix))]
        0
    }

    pub fn get_orphan_packages(&self) -> usize {
        #[cfg(unix)]
        return self.status.as_ref().map_or(0, |s| s.orphan_packages);
        #[cfg(not(unix))]
        0
    }

    pub fn get_updates_available(&self) -> usize {
        #[cfg(unix)]
        return self.status.as_ref().map_or(0, |s| s.updates_available);
        #[cfg(not(unix))]
        0
    }

    /// Findings and uncovered package counts from a reported daemon scan.
    pub fn get_security_findings_summary(&self) -> Option<(usize, usize)> {
        #[cfg(unix)]
        return self
            .status
            .as_ref()
            .and_then(StatusResult::scanned_vulnerability_summary);
        #[cfg(not(unix))]
        None
    }

    pub fn get_runtime_versions(&self) -> &[(String, String)] {
        #[cfg(unix)]
        return self
            .status
            .as_ref()
            .map_or(&[], |status| status.runtime_versions.as_slice());
        #[cfg(not(unix))]
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_audit_keeps_count_and_coverage_in_narrow_status_bar() {
        let audit = crate::core::security::scan::SecurityAuditResult {
            coverage: crate::core::security::scan::AuditCoverage::Unreported,
            total_vulnerabilities: 7,
            high_severity: 0,
            vulnerabilities: Vec::new(),
        };
        let result = App::audit_findings(&audit).map(|count| count.to_string());
        let mut app = test_app();
        super::super::report_action_result(&mut app, result, "security audit");
        let status = app.action_error.expect("missing coverage must fail");
        let visible: String = status.chars().take(79).collect();
        assert!(visible.contains("Reported findings: 7. Coverage incomplete"));
    }

    #[cfg(unix)]
    #[test]
    fn recent_history_reads_empty_state_without_creating_the_store() -> Result<()> {
        const CASE: &str =
            "cli::tui::app::tests::recent_history_reads_empty_state_without_creating_the_store";
        if crate::config::Settings::rerun_test_unprivileged(CASE)
            || crate::core::testing::run_isolated_test(CASE)
        {
            return Ok(());
        }
        let fixture = tempfile::tempdir()?;
        let store = fixture.path().join("missing-history");
        temp_env::with_var("OMG_DATA_DIR", Some(&store), || -> Result<()> {
            assert!(App::read_recent_history()?.is_empty());
            assert!(!store.exists());
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    fn recent_history_reads_the_archive_only_when_the_live_window_needs_it() -> Result<()> {
        use crate::core::history::{HistoryManager, TransactionType};

        const CASE: &str = "cli::tui::app::tests::recent_history_reads_the_archive_only_when_the_live_window_needs_it";
        if crate::config::Settings::rerun_test_unprivileged(CASE)
            || crate::core::testing::run_isolated_test(CASE)
        {
            return Ok(());
        }
        let fixture = tempfile::tempdir()?;
        let archive = fixture.path().join("history.json.archive.jsonl");
        temp_env::with_var("OMG_DATA_DIR", Some(fixture.path()), || -> Result<()> {
            let transaction = |id: usize| Transaction {
                id: id.to_string(),
                timestamp: jiff::Timestamp::UNIX_EPOCH,
                transaction_type: TransactionType::Sync,
                changes: Vec::new(),
                success: true,
            };
            let history = HistoryManager::new()?;
            let live: Vec<_> = (1..=51).map(transaction).collect();
            history.save(&live)?;
            std::fs::write(&archive, b"invalid archive")?;

            let recent = App::read_recent_history()?;
            assert_eq!(
                recent,
                live.iter().rev().take(50).cloned().collect::<Vec<_>>()
            );
            assert!(
                history.load().is_err(),
                "full history must still check the archive"
            );

            history.save(&live[..1])?;
            std::fs::write(&archive, serde_json::to_vec(&transaction(0))?)?;
            assert_eq!(
                App::read_recent_history()?,
                [transaction(1), transaction(0)]
            );

            history.save(&vec![transaction(1); 51])?;
            assert_eq!(
                App::read_recent_history()?,
                [transaction(1), transaction(0)]
            );
            Ok(())
        })
    }

    #[test]
    fn cache_button_requests_only_cache_on_supported_backends() {
        use crate::package_managers::Backend;

        assert_eq!(
            ConfirmationAction::CleanCache.prompt(),
            "Remove downloaded package caches?"
        );
        for backend in [Backend::Arch, Backend::Fedora] {
            assert_eq!(
                cache_clean_request(backend).unwrap(),
                CacheCleanRequest {
                    orphans: false,
                    cache: true,
                    aur: false,
                    all: false,
                }
            );
        }
        for (backend, guidance) in [
            (Backend::Debian, "APT backend"),
            (Backend::MacOS, "Homebrew"),
            (Backend::Mock, "test mode"),
        ] {
            let error = cache_clean_request(backend).unwrap_err().to_string();
            assert!(error.contains(guidance), "{backend:?}: {error}");
        }
    }

    #[test]
    fn fedora_dashboard_search_uses_the_selected_backend() {
        if std::env::var_os("OMG_TUI_FEDORA_SEARCH_CHILD").is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("fixture runtime");
            let results = runtime
                .block_on(App::search_packages("vim-enhanced"))
                .expect("Fedora search must have a backend");
            assert!(results.iter().any(|package| package.name == "vim-enhanced"));
            return;
        }
        let directory = tempfile::tempdir().expect("isolated backend data");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::tui::app::tests::fedora_dashboard_search_uses_the_selected_backend",
                "--nocapture",
            ])
            .env("OMG_TUI_FEDORA_SEARCH_CHILD", "1")
            .env("OMG_TEST_MODE", "1")
            .env("OMG_TEST_DISTRO", "fedora")
            .env("OMG_DISABLE_DAEMON", "1")
            .env("OMG_DATA_DIR", directory.path())
            .output()
            .expect("isolated Fedora adapter");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    fn test_app() -> App {
        let mut app = App::new_detached().with_tab(Tab::Packages);
        app.search_results = vec![crate::package_managers::SyncPackage {
            name: "firefox".to_string(),
            version: crate::package_managers::parse_version_or_zero("1.0"),
            description: "Browser".to_string(),
            repo: "official".to_string(),
            download_size: 0,
            installed: false,
        }];
        app
    }

    #[tokio::test]
    #[serial_test::serial(tui_direct_search)]
    async fn direct_search_gate_serializes_fallback_work() {
        let first = DIRECT_SEARCH_GATE.acquire().await.expect("gate open");

        assert!(DIRECT_SEARCH_GATE.try_acquire().is_err());
        drop(first);
        assert!(DIRECT_SEARCH_GATE.try_acquire().is_ok());
    }

    #[tokio::test]
    #[serial_test::serial(tui_direct_search)]
    async fn cancelled_search_keeps_native_work_serialized() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(run_direct_search(async move {
            started_tx.send(()).unwrap();
            finish_rx.await.unwrap();
            Ok(Vec::new())
        }));
        started_rx.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(
            DIRECT_SEARCH_GATE.try_acquire().is_err(),
            "cancelling a UI search must retain admission until native work finishes"
        );
        let (second_tx, mut second_rx) = tokio::sync::oneshot::channel();
        let second = tokio::spawn(run_direct_search(async move {
            second_tx.send(()).unwrap();
            Ok(Vec::new())
        }));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut second_rx)
                .await
                .is_err(),
            "a replacement UI search must wait for the original native operation"
        );
        finish_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        second_rx.await.unwrap();
    }

    #[tokio::test]
    async fn detached_refresh_never_enables_external_state() {
        let mut app = App::new_detached();
        let last_update = app.last_update;
        app.refresh().unwrap();

        assert!(!app.external_refresh_enabled);
        assert_eq!(app.last_update, last_update);
        assert!(!app.daemon_connected);
        assert!(app.history.is_empty());
        assert!(app.team_status.is_none());
    }

    #[test]
    fn cpu_usage_delta_handles_advancing_and_steady_samples() {
        let mut previous = None;
        let baseline = App::cpu_usage_delta(&mut previous, Some((100, 60)));
        assert!(baseline.abs() < f32::EPSILON);
        assert_eq!(previous, Some((100, 60)));

        let advancing = App::cpu_usage_delta(&mut previous, Some((140, 70)));
        assert!((advancing - 75.0).abs() < f32::EPSILON);
        assert_eq!(previous, Some((140, 70)));

        let steady = App::cpu_usage_delta(&mut previous, Some((140, 70)));
        assert!(steady.abs() < f32::EPSILON);

        let corrected = App::cpu_usage_delta(&mut previous, Some((145, 78)));
        assert!(corrected.abs() < f32::EPSILON);
        let recovered = App::cpu_usage_delta(&mut previous, Some((165, 88)));
        assert!((recovered - 50.0).abs() < f32::EPSILON);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn system_metrics_follow_dashboard_visibility() {
        let mut app = App::new_for_tab(Tab::Runtimes).unwrap();
        app.handle_key(KeyCode::Char('r'));
        app.last_update -= std::time::Duration::from_secs(2);
        app.tick().unwrap();
        assert!(
            app.prev_cpu_sample.is_none(),
            "Runtimes sampled CPU counters"
        );

        app.handle_key(KeyCode::Char('1'));
        assert!(
            app.prev_cpu_sample.is_some(),
            "Dashboard did not sample CPU counters"
        );

        app.handle_key(KeyCode::Char('3'));
        app.last_update -= std::time::Duration::from_secs(2);
        let hidden_sample = app.last_update;
        app.tick().unwrap();
        assert_eq!(app.last_update, hidden_sample);

        app.handle_key(KeyCode::Char('1'));
        assert!(app.last_update > hidden_sample);
    }

    #[test]
    fn enter_with_results_opens_confirmation_popup() {
        let mut app = test_app();
        app.handle_key(KeyCode::Enter);
        assert_eq!(
            app.pending_confirmation,
            Some(ConfirmationAction::InstallPackage("firefox".to_string()))
        );
        assert!(
            !app.enter_requests_confirmation(),
            "popup must suppress a second confirmation request"
        );
    }

    #[test]
    fn esc_cancels_popup_without_installing() {
        let mut app = test_app();
        app.pending_confirmation = Some(ConfirmationAction::CleanCache);
        app.handle_key(KeyCode::Esc);
        assert!(app.pending_confirmation.is_none());
    }

    #[test]
    fn running_action_rejects_a_second_confirmation() {
        let mut app = test_app();
        app.action_in_flight = true;

        app.request_confirmation(ConfirmationAction::UpdateSystem);

        assert!(app.pending_confirmation.is_none());
        assert_eq!(
            app.action_error.as_deref(),
            Some("another action is already running")
        );
    }

    #[test]
    fn enter_during_search_ends_search_and_does_not_open_popup() {
        let mut app = test_app();
        app.search_mode = true;
        app.search_query.push_str("fire");
        app.handle_key(KeyCode::Enter);
        assert!(!app.search_mode);
        assert!(
            app.pending_confirmation.is_none(),
            "committing a query must never install the stale selection"
        );
    }

    #[test]
    fn search_mode_treats_reserved_characters_as_query_text() {
        let mut app = test_app();
        app.search_mode = true;

        // Every one of these keys is a global shortcut outside search mode;
        // while typing they must be inserted into the query instead.
        for c in ['r', 'k', 'j', '5', '/'] {
            app.handle_key(KeyCode::Char(c));
        }

        assert_eq!(app.search_query, "rkj5/");
        assert!(app.search_mode);
        assert_eq!(app.current_tab, Tab::Packages);
    }

    #[test]
    fn emptying_search_query_clears_previous_results() {
        let mut app = test_app();
        app.search_mode = true;
        app.search_query.push('f');
        app.search_error = Some("old search failed".to_string());
        app.selected_index = 1;

        app.handle_key(KeyCode::Backspace);

        assert!(app.search_query.is_empty());
        assert!(app.search_results.is_empty());
        assert!(app.search_error.is_none());
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn esc_cancels_search_by_discarding_the_query() {
        let mut app = test_app();
        app.search_mode = true;
        app.search_query.push_str("fir");

        app.handle_key(KeyCode::Esc);

        assert!(!app.search_mode);
        assert!(
            app.search_query.is_empty(),
            "a cancelled query must not commit"
        );
        assert!(app.search_results.is_empty());
    }

    #[test]
    fn activity_navigation_stays_within_the_rendered_history_window() {
        let mut app = test_app();
        app.current_tab = Tab::Activity;
        app.history = (0..25)
            .map(|index| crate::core::history::Transaction {
                id: format!("tx-{index}"),
                timestamp: jiff::Timestamp::now(),
                transaction_type: crate::core::history::TransactionType::Install,
                changes: Vec::new(),
                success: true,
            })
            .collect();

        for _ in 0..30 {
            app.handle_key(KeyCode::Down);
        }

        assert_eq!(app.selected_index, 19);

        app.apply_history(app.history[..3].to_vec());
        assert_eq!(app.selected_index, 2);
        app.apply_history(Vec::new());
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn late_history_refresh_preserves_package_selection() {
        let mut app = test_app();
        app.current_tab = Tab::Packages;
        app.selected_index = 3;
        app.history_loaded = false;
        app.apply_history(Vec::new());
        assert!(app.history_loaded);
        assert_eq!(app.selected_index, 3);
    }

    #[test]
    fn tab_switch_resets_selection_and_search_state() {
        let mut app = test_app();
        app.search_mode = true;
        app.selected_index = 10;
        // Exit search first: while the query is open even digits belong to it.
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Char('5')); // Activity
        assert_eq!(app.current_tab, Tab::Activity);
        assert_eq!(app.selected_index, 0);
        assert!(!app.search_mode, "search mode must not leak across tabs");

        // Returning to Packages starts clean.
        app.handle_key(KeyCode::Tab);
        assert_eq!(app.current_tab, Tab::Team);
    }

    #[test]
    fn parse_netdev_stats_handles_unspaced_colon_and_loopback() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999   100    0    0    0     0          0         0 88888888   100    0    0    0     0       0          0
enp0s31f6:123456789012  98765  0  0  0  0  0  0  55555555555  43210  0  0  0  0  0  0
  lo0:   1000    10    0    0    0     0          0         0    2000    20    0    0    0     0       0          0
malformed line without colon
short: 1 2 3
";
        assert_eq!(
            App::parse_netdev_stats(sample),
            (123_456_789_012 + 1000, 55_555_555_555 + 2000)
        );
    }

    #[test]
    fn fleet_member_drift_summary_distinguishes_active_and_inactive() {
        assert_eq!(
            App::fleet_member_drift_summary(true),
            "Active (env unverified)"
        );
        assert_eq!(App::fleet_member_drift_summary(false), "Inactive");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_remote_team_status_maps_fleet_members_and_rejects_invalid_tokens() {
        async fn empty_members() -> Result<Vec<crate::core::license::TeamMember>> {
            Ok(Vec::new())
        }

        let _ = App::fetch_remote_team_status().await;

        let license = crate::core::license::StoredLicense {
            key: "OMG-TEST".to_string(),
            tier: "team".to_string(),
            features: Vec::new(),
            customer: Some("Acme".to_string()),
            expires_at: None,
            validated_at: 0,
            token: None,
            machine_id: None,
        };
        assert!(
            App::fetch_remote_team_status_with(|| Some(license.clone()), |_| false, empty_members)
                .await
                .is_none()
        );
        assert!(
            App::fetch_remote_team_status_with(|| Some(license.clone()), |_| true, empty_members)
                .await
                .expect("empty fleet status")
                .members
                .is_empty()
        );

        let status = App::fetch_remote_team_status_with(
            || Some(license),
            |_| true,
            || async {
                Ok(vec![
                    crate::core::license::TeamMember {
                        machine_id: "m1".to_string(),
                        hostname: Some("workstation".to_string()),
                        os: None,
                        arch: None,
                        omg_version: None,
                        last_seen_at: "2026-01-01T00:00:00Z".to_string(),
                        is_active: true,
                    },
                    crate::core::license::TeamMember {
                        machine_id: "m2".to_string(),
                        hostname: None,
                        os: None,
                        arch: None,
                        omg_version: None,
                        last_seen_at: String::new(),
                        is_active: false,
                    },
                ])
            },
        )
        .await
        .expect("remote team status");
        assert_eq!(status.config.name, "Acme Fleet");
        assert_eq!(status.members.len(), 2);
        assert_eq!(
            status.members[0].drift_summary.as_deref(),
            Some("Active (env unverified)")
        );
        assert_eq!(status.members[1].drift_summary.as_deref(), Some("Inactive"));
    }

    #[test]
    fn disk_usage_kib_falls_back_to_f_bsize_and_avoids_overflow() {
        assert_eq!(App::disk_usage_kib(4096, 8192, 1000, 250), (3000, 1000));
        assert_eq!(App::disk_usage_kib(0, 4096, 1000, 250), (3000, 1000));
        assert_eq!(App::disk_usage_kib(4096, 4096, 100, 200), (0, 800));

        // Large values whose u64 product would overflow must compute cleanly in u128.
        let large_blocks = u64::MAX / 2048;
        let (used, free) = App::disk_usage_kib(4096, 4096, large_blocks, large_blocks / 4);
        assert!(used > 0);
        assert!(free > 0);

        // Extreme values exceeding u64::MAX KiB saturate instead of wrapping.
        assert_eq!(
            App::disk_usage_kib(u64::MAX, 0, u64::MAX, u64::MAX),
            (0, u64::MAX)
        );
    }

    #[test]
    fn manual_refresh_flag_and_history_error_state_round_trip() {
        let mut app = App::new_detached();
        assert!(!app.take_refresh_requested());

        app.handle_key(KeyCode::Char('r'));
        assert!(app.take_refresh_requested());
        assert!(!app.take_refresh_requested());

        app.apply_history_error("corrupt history".to_string());
        assert!(!app.history_loaded);
        assert_eq!(app.history_error.as_deref(), Some("corrupt history"));

        app.apply_history(Vec::new());
        assert!(app.history_loaded);
        assert!(app.history_error.is_none());
    }

    #[test]
    fn local_refresh_skips_inactive_tabs_and_applies_updates() {
        for tab in [Tab::Packages, Tab::Runtimes, Tab::Activity] {
            assert!(App::collect_local_refresh(tab, None).is_none());
        }

        let mut app = App::new_detached();
        app.apply_local_refresh(LocalRefresh::SystemMetrics {
            metrics: SystemMetrics {
                cpu_usage: 42.5,
                memory_usage: 61.0,
                disk_usage: 100,
                disk_free: 200,
                network_rx: 10,
                network_tx: 20,
            },
            cpu_sample: Some((100, 50)),
        });
        assert!((app.system_metrics.cpu_usage - 42.5).abs() < f32::EPSILON);
        assert_eq!(app.prev_cpu_sample, Some((100, 50)));

        app.apply_local_refresh(LocalRefresh::SecurityPolicy(Box::new(Ok(
            crate::core::security::SecurityPolicy::default(),
        ))));
        assert!(matches!(app.security_policy, Some(Ok(_))));

        app.team_status = Some(TeamStatus {
            format_version: TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig::default(),
            lock_hash: "remote".to_string(),
            members: Vec::new(),
            updated_at: 0,
        });
        app.team_status_is_remote = true;
        // Missing local workspace must not clobber remote status.
        app.apply_local_refresh(LocalRefresh::LocalTeamStatus(None));
        assert!(app.team_status_is_remote);
        assert_eq!(
            app.team_status.as_ref().map(|s| s.lock_hash.as_str()),
            Some("remote")
        );

        app.apply_local_refresh(LocalRefresh::LocalTeamStatus(Some(Box::new(TeamStatus {
            format_version: TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig::default(),
            lock_hash: "local".to_string(),
            members: Vec::new(),
            updated_at: 0,
        }))));
        assert!(!app.team_status_is_remote);
        assert_eq!(
            app.team_status.as_ref().map(|s| s.lock_hash.as_str()),
            Some("local")
        );
    }

    #[test]
    fn local_refresh_and_tab_switch_cover_security_and_team_tabs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(App::read_local_team_status_in(dir.path()).is_none());

        let mut workspace = crate::core::env::team::TeamWorkspace::new(dir.path())?;
        workspace.init("team-test", "Test Team")?;
        let loaded = App::read_local_team_status_in(dir.path()).expect("initialized team status");
        assert_eq!(loaded.config.team_id, "team-test");

        assert!(matches!(
            App::collect_local_refresh(Tab::Security, None),
            Some(LocalRefresh::SecurityPolicy(_))
        ));
        assert!(matches!(
            App::collect_local_refresh(Tab::Team, None),
            Some(LocalRefresh::LocalTeamStatus(_))
        ));

        let mut app = App::new_detached();
        app.external_refresh_enabled = true;
        app.switch_tab(Tab::Security);
        assert!(app.security_policy.is_some());
        app.switch_tab(Tab::Team);
        assert_eq!(app.current_tab, Tab::Team);
        Ok(())
    }
}
