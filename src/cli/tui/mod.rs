use anyhow::{Context, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{
        Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use futures::FutureExt;
use ratatui::{Terminal, backend::CrosstermBackend};
use std::future::Future;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

pub mod app;
mod ui;

// Constants for TUI behavior
const POLL_TIMEOUT_MS: u64 = 100;
const METRICS_REFRESH_INTERVAL_SECS: u64 = 1;
const REFRESH_INTERVAL_SECS: u64 = 5;
const TEAM_REFRESH_INTERVAL_SECS: u64 = 5 * 60;
/// Minimum idle time after the last keystroke before a search is dispatched,
/// so typing does not fire one daemon/apt query per character.
const SEARCH_DEBOUNCE_MS: u64 = 250;

/// Outcome of a background action: `(label, Ok(summary-or-empty))`.
type ActionResult = (&'static str, anyhow::Result<String>);

type HistoryResult = std::result::Result<Vec<crate::core::history::Transaction>, String>;

struct LocalRefreshCompletion {
    is_metrics: bool,
    update: Option<app::LocalRefresh>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchRequestId(u64);

struct SearchCompletion {
    request_id: SearchRequestId,
    result: Result<Vec<crate::package_managers::SyncPackage>, String>,
}

enum SearchRequest {
    Running {
        request_id: SearchRequestId,
        task: tokio::task::JoinHandle<()>,
    },
    Completed {
        request_id: SearchRequestId,
    },
}

impl SearchRequest {
    const fn request_id(&self) -> SearchRequestId {
        match self {
            Self::Running { request_id, .. } | Self::Completed { request_id } => *request_id,
        }
    }
}

fn should_quit(key: KeyEvent, search_mode: bool) -> bool {
    (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        || (key.code == KeyCode::Char('q') && key.modifiers.is_empty() && !search_mode)
}

fn should_dispatch_key(key: KeyEvent) -> bool {
    !key.modifiers.contains(KeyModifiers::CONTROL)
}

fn should_refresh_daemon(in_flight: bool, elapsed: Duration) -> bool {
    !in_flight && elapsed >= Duration::from_secs(REFRESH_INTERVAL_SECS)
}

fn should_refresh_team(tab: app::Tab, in_flight: bool, elapsed: Duration) -> bool {
    tab == app::Tab::Team
        && !in_flight
        && elapsed >= Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS)
}

fn shows_package_history(tab: app::Tab) -> bool {
    matches!(tab, app::Tab::Dashboard | app::Tab::Activity)
}

fn search_session_started(was_search_mode: bool, search_mode: bool) -> bool {
    !was_search_mode && search_mode
}

fn search_needs_dispatch(
    query: &str,
    last_search: &str,
    active_request_id: Option<SearchRequestId>,
) -> bool {
    !query.is_empty() && (query != last_search || active_request_id.is_none())
}

pub async fn run() -> Result<()> {
    let app = app::App::new()?;
    run_tui_with_app(app).await
}

pub async fn run_with_tab(tab: app::Tab) -> Result<()> {
    let app = app::App::new_for_tab(tab)?;
    run_tui_with_app(app).await
}

type TuiWriter = Box<dyn io::Write + Send>;
type TuiTerminal = Terminal<CrosstermBackend<TuiWriter>>;
type ActionFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;
type TeamStatusFuture =
    std::pin::Pin<Box<dyn Future<Output = Option<crate::core::env::team::TeamStatus>> + Send>>;
type AuditFuture = std::pin::Pin<Box<dyn Future<Output = Result<usize>> + Send>>;

trait TerminalActionRunner: Send {
    fn run<'a>(
        &'a mut self,
        terminal: &'a mut TuiTerminal,
        app: &'a mut app::App,
        action: app::ConfirmationAction,
    ) -> ActionFuture<'a>;
}

struct LiveTerminalActionRunner;

impl TerminalActionRunner for LiveTerminalActionRunner {
    fn run<'a>(
        &'a mut self,
        terminal: &'a mut TuiTerminal,
        app: &'a mut app::App,
        action: app::ConfirmationAction,
    ) -> ActionFuture<'a> {
        Box::pin(run_terminal_action(terminal, app, action))
    }
}

struct AppHooks {
    spawn_input: Box<dyn FnOnce() -> io::Result<TerminalInputWorker> + Send>,
    spawn_history: Box<
        dyn FnMut(&tokio::sync::mpsc::Sender<HistoryResult>) -> std::result::Result<(), String>
            + Send,
    >,
    fetch_team: Box<dyn FnMut() -> TeamStatusFuture + Send>,
    run_audit: Box<dyn FnMut() -> AuditFuture + Send>,
    run_action: Box<dyn TerminalActionRunner>,
}

struct TerminalHooks {
    enable_raw: Box<dyn FnOnce() -> io::Result<()> + Send>,
    disable_raw: Box<dyn Fn() -> io::Result<()> + Send>,
    make_writer: Box<dyn FnMut() -> TuiWriter + Send>,
    create_terminal: Box<dyn FnOnce(CrosstermBackend<TuiWriter>) -> io::Result<TuiTerminal> + Send>,
    spawn_input: Box<dyn FnOnce() -> io::Result<TerminalInputWorker> + Send>,
    spawn_history: Box<
        dyn FnMut(&tokio::sync::mpsc::Sender<HistoryResult>) -> std::result::Result<(), String>
            + Send,
    >,
    fetch_team: Box<dyn FnMut() -> TeamStatusFuture + Send>,
    run_audit: Box<dyn FnMut() -> AuditFuture + Send>,
    run_action: Box<dyn TerminalActionRunner>,
    restore: Box<dyn FnMut(&mut TuiTerminal) -> Result<()> + Send>,
}

/// Centralized TUI setup and teardown to avoid code duplication
async fn run_tui_with_app(mut app: app::App) -> Result<()> {
    let hooks = TerminalHooks {
        enable_raw: Box::new(enable_raw_mode),
        disable_raw: Box::new(disable_raw_mode),
        make_writer: Box::new(|| Box::new(io::stdout())),
        create_terminal: Box::new(Terminal::new),
        spawn_input: Box::new(TerminalInputWorker::spawn),
        spawn_history: Box::new(spawn_history_refresh),
        fetch_team: Box::new(|| Box::pin(app::App::fetch_remote_team_status())),
        run_audit: Box::new(|| Box::pin(app::App::run_security_audit())),
        run_action: Box::new(LiveTerminalActionRunner),
        restore: Box::new(restore_terminal),
    };
    run_tui_with(&mut app, console::user_attended(), hooks).await
}

async fn run_tui_with(app: &mut app::App, attended: bool, mut hooks: TerminalHooks) -> Result<()> {
    anyhow::ensure!(
        attended,
        "Interactive dashboard requires an interactive terminal"
    );

    // Setup terminal. Every fallible step must restore previously-acquired
    // terminal state on failure, or the user's shell is left in raw mode.
    (hooks.enable_raw)()?;
    let mut stdout = (hooks.make_writer)();
    if let Err(err) = execute!(stdout, EnterAlternateScreen) {
        if let Err(cleanup_err) = first_cleanup_error([(hooks.disable_raw)()]) {
            let msg =
                format!("Failed to restore terminal after alternate screen error: {cleanup_err}");
            tracing::warn!("{msg}");
        }
        return Err(err.into());
    }

    let mut terminal = match (hooks.create_terminal)(CrosstermBackend::new(stdout))
        .and_then(|mut terminal| terminal.hide_cursor().map(|()| terminal))
    {
        Ok(terminal) => terminal,
        Err(err) => {
            if let Err(cleanup_err) = first_cleanup_error([
                (hooks.disable_raw)(),
                execute!((hooks.make_writer)(), LeaveAlternateScreen),
            ]) {
                let msg =
                    format!("Failed to restore terminal after initialization error: {cleanup_err}");
                tracing::warn!("{msg}");
            }
            return Err(err.into());
        }
    };

    // Catch panics from the event loop so raw mode and the alternate screen
    // are restored before the panic resumes.
    let app_hooks = AppHooks {
        spawn_input: hooks.spawn_input,
        spawn_history: hooks.spawn_history,
        fetch_team: hooks.fetch_team,
        run_audit: hooks.run_audit,
        run_action: hooks.run_action,
    };
    let app_result = std::panic::AssertUnwindSafe(run_app(&mut terminal, app, app_hooks))
        .catch_unwind()
        .await;
    let cleanup_result = (hooks.restore)(&mut terminal);

    match app_result {
        Ok(result) => result.and(cleanup_result),
        Err(payload) => {
            if let Err(error) = cleanup_result {
                tracing::error!("Failed to restore terminal after TUI panic: {error}");
            }
            std::panic::resume_unwind(payload)
        }
    }
}

fn first_cleanup_error(steps: impl IntoIterator<Item = io::Result<()>>) -> Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    for step in steps {
        if let Err(err) = step {
            first_err.get_or_insert_with(|| err.into());
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Restore terminal state, attempting every cleanup step and returning the first error.
fn restore_terminal(terminal: &mut TuiTerminal) -> Result<()> {
    first_cleanup_error([
        disable_raw_mode(),
        execute!(terminal.backend_mut(), LeaveAlternateScreen),
        terminal.show_cursor(),
    ])
}

fn resume_terminal(terminal: &mut TuiTerminal) -> Result<()> {
    enable_raw_mode()?;
    redraw_alternate_screen(terminal)
}

fn redraw_alternate_screen(
    terminal: &mut Terminal<CrosstermBackend<impl io::Write>>,
) -> Result<()> {
    execute!(
        terminal.backend_mut(),
        EnterAlternateScreen,
        Clear(ClearType::All)
    )?;
    terminal.hide_cursor()?;
    // Reset both draw buffers to match the cleared alternate screen.
    terminal.current_buffer_mut().reset();
    terminal.swap_buffers();
    Ok(())
}

struct TerminalInputWorker {
    pause: Arc<AtomicBool>,
    paused_rx: tokio::sync::mpsc::Receiver<()>,
    resume_tx: std::sync::mpsc::SyncSender<()>,
    event_rx: tokio::sync::mpsc::Receiver<io::Result<Event>>,
}

impl TerminalInputWorker {
    fn spawn() -> io::Result<Self> {
        Self::spawn_with(event::poll, event::read)
    }

    fn spawn_with<P, R>(mut poll_fn: P, mut read_fn: R) -> io::Result<Self>
    where
        P: FnMut(Duration) -> io::Result<bool> + Send + 'static,
        R: FnMut() -> io::Result<Event> + Send + 'static,
    {
        let pause = Arc::new(AtomicBool::new(false));
        let pause_flag = Arc::clone(&pause);
        let (paused_tx, paused_rx) = tokio::sync::mpsc::channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(16);

        let handle = std::thread::Builder::new()
            .name("omg-terminal-input".to_owned())
            .spawn(move || {
                loop {
                    if pause_flag.load(Ordering::Acquire) {
                        if paused_tx.blocking_send(()).is_err() || resume_rx.recv().is_err() {
                            break;
                        }
                        continue;
                    }
                    if event_tx.is_closed() {
                        break;
                    }
                    match poll_fn(Duration::from_millis(POLL_TIMEOUT_MS)) {
                        Ok(true) => {
                            if event_tx.blocking_send(read_fn()).is_err() {
                                break;
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            let _ = event_tx.blocking_send(Err(err));
                            break;
                        }
                    }
                }
            });
        let _ = handle?;

        Ok(Self {
            pause,
            paused_rx,
            resume_tx,
            event_rx,
        })
    }

    async fn pause(&mut self) {
        self.pause.store(true, Ordering::Release);
        loop {
            tokio::select! {
                biased;
                ev = self.event_rx.recv() => {
                    if ev.is_none() {
                        break;
                    }
                }
                _ = self.paused_rx.recv() => break,
            }
        }
    }

    fn resume(&self) {
        self.pause.store(false, Ordering::Release);
        let _ = self.resume_tx.send(());
    }
}

fn spawn_history_refresh(
    history_tx: &tokio::sync::mpsc::Sender<HistoryResult>,
) -> std::result::Result<(), String> {
    spawn_history_refresh_with(history_tx, app::App::read_recent_history)
}

fn spawn_history_refresh_with<F>(
    history_tx: &tokio::sync::mpsc::Sender<HistoryResult>,
    reader: F,
) -> std::result::Result<(), String>
where
    F: FnOnce() -> Result<Vec<crate::core::history::Transaction>>
        + std::panic::UnwindSafe
        + Send
        + 'static,
{
    let sender = history_tx.clone();
    // Dropping this thread's handle lets the terminal exit even if a
    // package transaction still holds the history lock.
    let spawn_result = std::thread::Builder::new()
        .name("omg-history".to_owned())
        .spawn(move || {
            let result = match std::panic::catch_unwind(reader) {
                Ok(Ok(history)) => Ok(history),
                Ok(Err(err)) => {
                    tracing::warn!("Failed to load package history: {err:#}");
                    Err(format!("Package history error: {err}"))
                }
                Err(_) => {
                    tracing::warn!("Package history worker panicked");
                    Err("Package history worker panicked".to_string())
                }
            };
            let _ = sender.blocking_send(result);
        });
    finish_history_spawn(spawn_result)
}

fn finish_history_spawn<T>(result: io::Result<T>) -> std::result::Result<(), String> {
    result.map(|_| ()).map_err(|err| {
        tracing::warn!("Failed to spawn history refresh worker: {err}");
        format!("Failed to load package history: {err}")
    })
}

fn apply_history_result(app: &mut app::App, result: HistoryResult) {
    match result {
        Ok(history) => app.apply_history(history),
        Err(error) => app.apply_history_error(error),
    }
}

fn dispatch_local_refresh(
    tab: app::Tab,
    prev_cpu_sample: Option<(u64, u64)>,
    local_tx: &tokio::sync::mpsc::Sender<LocalRefreshCompletion>,
) -> bool {
    dispatch_local_refresh_with(
        tab,
        prev_cpu_sample,
        local_tx,
        app::App::collect_local_refresh,
    )
}

fn dispatch_local_refresh_with<F>(
    tab: app::Tab,
    prev_cpu_sample: Option<(u64, u64)>,
    local_tx: &tokio::sync::mpsc::Sender<LocalRefreshCompletion>,
    collect: F,
) -> bool
where
    F: FnOnce(app::Tab, Option<(u64, u64)>) -> Option<app::LocalRefresh> + Send + 'static,
{
    if !matches!(
        tab,
        app::Tab::Dashboard | app::Tab::Security | app::Tab::Team
    ) {
        return false;
    }
    let is_metrics = tab == app::Tab::Dashboard;
    let sender = local_tx.clone();
    tokio::spawn(async move {
        let update = match tokio::task::spawn_blocking(move || collect(tab, prev_cpu_sample)).await
        {
            Ok(update) => update,
            Err(err) => {
                tracing::warn!("Local TUI refresh worker failed: {err}");
                None
            }
        };
        let _ = sender
            .send(LocalRefreshCompletion { is_metrics, update })
            .await;
    });
    true
}

fn expire_refresh_timers(
    app: &mut app::App,
    #[cfg(unix)] last_daemon_refresh: &mut Instant,
    last_team_refresh: &mut Instant,
    history_refresh_requested: &mut bool,
) {
    let now = Instant::now();
    app.last_tick = now
        .checked_sub(Duration::from_secs(REFRESH_INTERVAL_SECS))
        .unwrap_or(now);
    app.last_update = now
        .checked_sub(Duration::from_secs(METRICS_REFRESH_INTERVAL_SECS))
        .unwrap_or(now);
    #[cfg(unix)]
    {
        *last_daemon_refresh = now
            .checked_sub(Duration::from_secs(REFRESH_INTERVAL_SECS))
            .unwrap_or(now);
    }
    *last_team_refresh = now
        .checked_sub(Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS))
        .unwrap_or(now);
    if app.external_refresh_enabled && shows_package_history(app.current_tab) {
        *history_refresh_requested = true;
    }
}

fn next_wakeup_deadline(
    app: &app::App,
    last_search: &str,
    active_search_id: Option<SearchRequestId>,
    metrics_in_flight: bool,
    local_in_flight: bool,
    history_in_flight: bool,
    #[cfg(unix)] daemon_in_flight: bool,
    #[cfg(unix)] last_daemon_refresh: Instant,
    team_in_flight: bool,
    last_team_refresh: Instant,
) -> Option<Instant> {
    let mut earliest: Option<Instant> = None;
    let mut consider = |candidate: Instant| {
        earliest = Some(match earliest {
            Some(current) => current.min(candidate),
            None => candidate,
        });
    };

    if app.search_mode && search_needs_dispatch(&app.search_query, last_search, active_search_id) {
        consider(app.last_query_change + Duration::from_millis(SEARCH_DEBOUNCE_MS));
    }
    if app.external_refresh_enabled {
        if app.current_tab == app::Tab::Dashboard && !metrics_in_flight {
            consider(app.last_update + Duration::from_secs(METRICS_REFRESH_INTERVAL_SECS));
        }
        if matches!(app.current_tab, app::Tab::Security | app::Tab::Team) && !local_in_flight {
            consider(app.last_tick + Duration::from_secs(REFRESH_INTERVAL_SECS));
        }
        if shows_package_history(app.current_tab) && !history_in_flight {
            consider(app.last_tick + Duration::from_secs(REFRESH_INTERVAL_SECS));
        }
    }
    #[cfg(unix)]
    if !daemon_in_flight {
        consider(last_daemon_refresh + Duration::from_secs(REFRESH_INTERVAL_SECS));
    }
    if app.current_tab == app::Tab::Team && !team_in_flight {
        consider(last_team_refresh + Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS));
    }

    earliest
}

#[cfg(unix)]
async fn recv_daemon_status(
    rx: &mut tokio::sync::mpsc::Receiver<(bool, Option<crate::daemon::protocol::StatusResult>)>,
) -> Option<(bool, Option<crate::daemon::protocol::StatusResult>)> {
    rx.recv().await
}

#[cfg(not(unix))]
async fn recv_daemon_status(_rx: &mut ()) -> Option<()> {
    std::future::pending().await
}

async fn execute_confirmed_action(
    input: &mut TerminalInputWorker,
    terminal: &mut TuiTerminal,
    app: &mut app::App,
    action: app::ConfirmationAction,
    run_action: &mut dyn TerminalActionRunner,
) -> Result<()> {
    input.pause().await;
    let action_result = run_action.run(terminal, app, action).await;
    input.resume();
    action_result
}

async fn run_app(
    terminal: &mut TuiTerminal,
    app: &mut app::App,
    mut hooks: AppHooks,
) -> Result<()> {
    let mut input = (hooks.spawn_input)()?;
    let mut last_search = String::new();
    let mut next_search_id = 0;
    let mut search_request = None;
    let (action_tx, mut action_rx) = tokio::sync::mpsc::channel::<ActionResult>(1);
    let (search_tx, mut search_rx) = tokio::sync::mpsc::channel::<SearchCompletion>(8);
    let (team_tx, mut team_rx) =
        tokio::sync::mpsc::channel::<Option<crate::core::env::team::TeamStatus>>(1);
    let (history_tx, mut history_rx) = tokio::sync::mpsc::channel::<HistoryResult>(1);
    let (local_tx, mut local_rx) = tokio::sync::mpsc::channel::<LocalRefreshCompletion>(4);
    let mut history_refresh_in_flight = false;
    let mut history_refresh_requested = app.external_refresh_enabled;
    let mut metrics_refresh_in_flight = false;
    let mut local_refresh_in_flight = false;
    #[cfg(unix)]
    let (daemon_tx, mut daemon_rx) =
        tokio::sync::mpsc::channel::<(bool, Option<crate::daemon::protocol::StatusResult>)>(1);
    #[cfg(not(unix))]
    let mut daemon_rx = ();
    #[cfg(unix)]
    let mut daemon_refresh_in_flight = false;
    #[cfg(unix)]
    let mut last_daemon_refresh = Instant::now()
        .checked_sub(Duration::from_secs(REFRESH_INTERVAL_SECS))
        .unwrap_or_else(Instant::now);
    let mut team_refresh_in_flight = false;
    let mut last_team_refresh = Instant::now()
        .checked_sub(Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS))
        .unwrap_or_else(Instant::now);
    let mut needs_redraw = true;

    loop {
        if app.take_refresh_requested() {
            expire_refresh_timers(
                app,
                #[cfg(unix)]
                &mut last_daemon_refresh,
                &mut last_team_refresh,
                &mut history_refresh_requested,
            );
        }

        // Dispatch debounced search once typing has paused.
        if app.search_mode
            && search_needs_dispatch(
                &app.search_query,
                &last_search,
                search_request.as_ref().map(SearchRequest::request_id),
            )
            && app.last_query_change.elapsed() >= Duration::from_millis(SEARCH_DEBOUNCE_MS)
        {
            last_search.clone_from(&app.search_query);
            search_request = Some(dispatch_search(
                app,
                &last_search,
                &search_tx,
                &mut next_search_id,
            ));
            needs_redraw = true;
        }

        // Offload periodic local I/O (policy/team/metrics) to blocking workers.
        if app.external_refresh_enabled {
            if app.last_tick.elapsed() >= Duration::from_secs(REFRESH_INTERVAL_SECS) {
                app.last_tick = Instant::now();
                if shows_package_history(app.current_tab) {
                    history_refresh_requested = true;
                }
                if matches!(app.current_tab, app::Tab::Security | app::Tab::Team)
                    && !local_refresh_in_flight
                {
                    local_refresh_in_flight =
                        dispatch_local_refresh(app.current_tab, None, &local_tx);
                }
            }

            if app.current_tab == app::Tab::Dashboard
                && !metrics_refresh_in_flight
                && app.last_update.elapsed() >= Duration::from_secs(METRICS_REFRESH_INTERVAL_SECS)
            {
                app.last_update = Instant::now();
                metrics_refresh_in_flight =
                    dispatch_local_refresh(app::Tab::Dashboard, app.prev_cpu_sample, &local_tx);
            }
        }

        if history_refresh_requested
            && !history_refresh_in_flight
            && shows_package_history(app.current_tab)
        {
            history_refresh_requested = false;
            match (hooks.spawn_history)(&history_tx) {
                Ok(()) => history_refresh_in_flight = true,
                Err(error) => {
                    app.apply_history_error(error);
                    needs_redraw = true;
                }
            }
        }

        #[cfg(unix)]
        if should_refresh_daemon(daemon_refresh_in_flight, last_daemon_refresh.elapsed()) {
            daemon_refresh_in_flight = true;
            last_daemon_refresh = Instant::now();
            let sender = daemon_tx.clone();
            tokio::spawn(async move {
                let status = app::App::fetch_daemon_status().await;
                let _ = sender.send(status).await;
            });
        }

        maybe_dispatch_team_refresh(
            app.current_tab,
            &mut team_refresh_in_flight,
            &mut last_team_refresh,
            &team_tx,
            || (hooks.fetch_team)(),
        );

        if needs_redraw {
            terminal.draw(|f| ui::draw(f, app))?;
            needs_redraw = false;
        }

        let wakeup = next_wakeup_deadline(
            app,
            &last_search,
            search_request.as_ref().map(SearchRequest::request_id),
            metrics_refresh_in_flight,
            local_refresh_in_flight,
            history_refresh_in_flight,
            #[cfg(unix)]
            daemon_refresh_in_flight,
            #[cfg(unix)]
            last_daemon_refresh,
            team_refresh_in_flight,
            last_team_refresh,
        );
        let sleep = async {
            match wakeup {
                Some(deadline) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            maybe_event = input.event_rx.recv() => {
                let event = maybe_event.context("Terminal input worker stopped")??;
                match event {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        if should_quit(key, app.search_mode) {
                            return Ok(());
                        }
                        // Control-modified characters must never fall through to a
                        // destructive single-key action or become search text.
                        if !should_dispatch_key(key) {
                            continue;
                        }

                        let was_search_mode = app.search_mode;
                        let previous_tab = app.current_tab;

                        // While typing a query, global shortcuts must not fire AND
                        // every key must reach App::handle_key's search-input block.
                        // handle_special_key_actions is where normal keys are routed
                        // to handle_key via its catch-all, so skipping it during a
                        // query would freeze all input (audit sec2 F-09).
                        let terminal_action = if app.search_mode {
                            app.handle_key(key.code);
                            None
                        } else {
                            handle_special_key_actions_with(app, key.code, &action_tx, || {
                                (hooks.run_audit)()
                            })
                        };

                        if search_session_started(was_search_mode, app.search_mode) {
                            last_search.clear();
                            cancel_search(&mut search_request);
                        } else if was_search_mode && !app.search_mode && app.search_query.is_empty() {
                            cancel_search(&mut search_request);
                        }
                        if app.search_mode && app.search_query != last_search {
                            cancel_search(&mut search_request);
                        }

                        // A query committed with Enter before the debounce elapsed
                        // must be fetched immediately so the shown results match the
                        // final query. (Esc clears the query, so a cancelled search
                        // can never satisfy this condition.)
                        let committed = was_search_mode
                            && !app.search_mode
                            && search_needs_dispatch(
                                &app.search_query,
                                &last_search,
                                search_request.as_ref().map(SearchRequest::request_id),
                            );
                        if committed {
                            last_search.clone_from(&app.search_query);
                            search_request = Some(dispatch_search(
                                app,
                                &last_search,
                                &search_tx,
                                &mut next_search_id,
                            ));
                        }

                        if app.external_refresh_enabled
                            && shows_package_history(app.current_tab)
                            && !shows_package_history(previous_tab)
                        {
                            history_refresh_requested = true;
                        }

                        if let Some(action) = terminal_action {
                            execute_confirmed_action(
                                &mut input,
                                terminal,
                                app,
                                action,
                                hooks.run_action.as_mut(),
                            )
                            .await?;
                        }
                        needs_redraw = true;
                    }
                    Event::Resize(_, _) => {
                        needs_redraw = true;
                    }
                    _ => {}
                }
            }
            Some((label, result)) = action_rx.recv() => {
                app.action_in_flight = false;
                report_action_result(app, result, label);
                needs_redraw = true;
            }
            Some(completion) = search_rx.recv() => {
                let completed_request_id = completion.request_id;
                if apply_search_completion(
                    app,
                    search_request.as_ref().map(SearchRequest::request_id),
                    completion,
                ) {
                    search_request = Some(SearchRequest::Completed {
                        request_id: completed_request_id,
                    });
                    needs_redraw = true;
                }
            }
            Some(daemon_update) = recv_daemon_status(&mut daemon_rx) => {
                #[cfg(unix)]
                {
                    let (connected, status) = daemon_update;
                    daemon_refresh_in_flight = false;
                    app.apply_daemon_status(connected, status);
                    needs_redraw = true;
                }
                #[cfg(not(unix))]
                let () = daemon_update;
            }
            Some(remote_status) = team_rx.recv() => {
                team_refresh_in_flight = false;
                if let Some(status) = remote_status
                    && (app.team_status.is_none() || app.team_status_is_remote)
                {
                    app.team_status = Some(status);
                    app.team_status_is_remote = true;
                    needs_redraw = true;
                }
            }
            Some(history_result) = history_rx.recv() => {
                history_refresh_in_flight = false;
                apply_history_result(app, history_result);
                needs_redraw = true;
            }
            Some(local_completion) = local_rx.recv() => {
                if local_completion.is_metrics {
                    metrics_refresh_in_flight = false;
                } else {
                    local_refresh_in_flight = false;
                }
                if let Some(update) = local_completion.update {
                    app.apply_local_refresh(update);
                    needs_redraw = true;
                }
            }
            () = sleep => {}
        }
    }
}

fn maybe_dispatch_team_refresh<F>(
    tab: app::Tab,
    in_flight: &mut bool,
    last_refresh: &mut Instant,
    team_tx: &tokio::sync::mpsc::Sender<Option<crate::core::env::team::TeamStatus>>,
    fetch: impl FnOnce() -> F,
) where
    F: Future<Output = Option<crate::core::env::team::TeamStatus>> + Send + 'static,
{
    if should_refresh_team(tab, *in_flight, last_refresh.elapsed()) {
        *in_flight = true;
        *last_refresh = Instant::now();
        dispatch_team_refresh(team_tx, fetch());
    }
}

fn dispatch_team_refresh(
    team_tx: &tokio::sync::mpsc::Sender<Option<crate::core::env::team::TeamStatus>>,
    fut: impl Future<Output = Option<crate::core::env::team::TeamStatus>> + Send + 'static,
) {
    let sender = team_tx.clone();
    tokio::spawn(async move {
        let status = fut.await;
        let _ = sender.send(status).await;
    });
}

fn format_security_audit_summary(vulns: usize) -> String {
    if vulns > 0 {
        tracing::warn!("Found {vulns} vulnerabilities");
    }
    format!("{vulns} reported vulnerabilities")
}

fn dispatch_search(
    app: &mut app::App,
    query: &str,
    sender: &tokio::sync::mpsc::Sender<SearchCompletion>,
    next_search_id: &mut u64,
) -> SearchRequest {
    app.search_results.clear();
    app.search_error = None;
    app.selected_index = 0;

    *next_search_id = next_search_id.wrapping_add(1);
    let request_id = SearchRequestId(*next_search_id);
    let query = query.to_string();
    let sender = sender.clone();
    let task = tokio::spawn(async move {
        let result = app::App::search_packages(&query)
            .await
            .map_err(|error| crate::cli::style::sanitize_terminal_text(&format!("{error:#}")));
        let _ = sender.send(SearchCompletion { request_id, result }).await;
    });
    SearchRequest::Running { request_id, task }
}

fn cancel_search(search_request: &mut Option<SearchRequest>) {
    if let Some(SearchRequest::Running { task, .. }) = search_request.take() {
        task.abort();
    }
}

fn apply_search_completion(
    app: &mut app::App,
    active_request_id: Option<SearchRequestId>,
    completion: SearchCompletion,
) -> bool {
    if active_request_id != Some(completion.request_id) {
        return false;
    }
    match completion.result {
        Ok(mut packages) => {
            for pkg in &mut packages {
                pkg.name = crate::cli::style::sanitize_terminal_text(&pkg.name);
                pkg.description = crate::cli::style::sanitize_terminal_text(&pkg.description);
            }
            app.search_results = packages;
            app.search_error = None;
        }
        Err(error) => {
            app.search_results.clear();
            app.search_error = Some(error);
        }
    }
    true
}

/// Spawn a long-running package operation on a background task.
///
/// Ordering guarantees: actions are serialized by `App::action_in_flight`
/// (at most one runs at a time), each sends exactly one completion message,
/// and the event loop drains those messages FIFO before the next draw. Model
/// state is therefore only ever mutated from the loop task itself.
fn spawn_action(
    app: &mut app::App,
    label: &'static str,
    action_tx: &tokio::sync::mpsc::Sender<ActionResult>,
    fut: impl Future<Output = anyhow::Result<String>> + Send + 'static,
) {
    if app.action_in_flight {
        app.action_error = Some("another action is already running".to_string());
        return;
    }
    app.action_in_flight = true;
    app.action_error = None;
    app.action_summary = Some(format!("{label} in progress"));
    let sender = action_tx.clone();
    tokio::spawn(async move {
        let outcome = fut.await;
        let _ = sender.send((label, outcome)).await;
    });
}

#[cfg(test)]
fn handle_special_key_actions(
    app: &mut app::App,
    key_code: KeyCode,
    action_tx: &tokio::sync::mpsc::Sender<ActionResult>,
) -> Option<app::ConfirmationAction> {
    handle_special_key_actions_with(app, key_code, action_tx, app::App::run_security_audit)
}

fn handle_special_key_actions_with<F, Fut>(
    app: &mut app::App,
    key_code: KeyCode,
    action_tx: &tokio::sync::mpsc::Sender<ActionResult>,
    run_audit: F,
) -> Option<app::ConfirmationAction>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<usize>> + Send + 'static,
{
    if app.pending_confirmation.is_some() {
        match key_code {
            KeyCode::Enter => return app.take_confirmation(),
            KeyCode::Esc => app.handle_key(KeyCode::Esc),
            _ => {}
        }
        return None;
    }

    match key_code {
        KeyCode::Char('u') if app.current_tab == app::Tab::Dashboard => {
            app.request_confirmation(app::ConfirmationAction::UpdateSystem);
        }
        KeyCode::Char('c') if app.current_tab == app::Tab::Dashboard => {
            app.request_confirmation(app::ConfirmationAction::CleanCache);
        }
        KeyCode::Char('o') if app.current_tab == app::Tab::Dashboard => {
            app.request_confirmation(app::ConfirmationAction::RemoveOrphans);
        }
        KeyCode::Char('a') if app.current_tab == app::Tab::Security => {
            let audit_fut = run_audit();
            spawn_action(app, "security audit", action_tx, async move {
                let vulns = audit_fut.await?;
                Ok(format_security_audit_summary(vulns))
            });
        }
        _ => app.handle_key(key_code),
    }
    None
}

async fn run_terminal_action(
    terminal: &mut TuiTerminal,
    app: &mut app::App,
    action: app::ConfirmationAction,
) -> Result<()> {
    app.action_in_flight = true;
    if let Err(error) = restore_terminal(terminal) {
        app.action_in_flight = false;
        return Err(error);
    }

    let (label, result) = match action {
        app::ConfirmationAction::InstallPackage(package_name) => {
            let result = app::App::install_package(&package_name)
                .await
                .map(|()| format!("installed {package_name}"));
            ("install", result)
        }
        app::ConfirmationAction::UpdateSystem => (
            "update system",
            app::App::update_system().await.map(|()| String::new()),
        ),
        app::ConfirmationAction::CleanCache => (
            "clean cache",
            app::App::clean_cache().await.map(|()| String::new()),
        ),
        app::ConfirmationAction::RemoveOrphans => (
            "remove orphans",
            app::App::remove_orphans().await.map(|()| String::new()),
        ),
    };

    let resume_result = resume_terminal(terminal);
    app.action_in_flight = false;
    report_action_result(app, result, label);
    force_refresh(app);
    resume_result
}

fn report_action_result(app: &mut app::App, result: anyhow::Result<String>, action: &str) {
    app.action_summary = None;
    match result {
        Ok(summary) => {
            app.action_error = None;
            if !summary.is_empty() {
                tracing::info!("{action}: {summary}");
                app.action_summary = Some(format!("{action}: {summary}"));
            }
        }
        Err(e) => {
            tracing::error!("Failed to {action}: {e}");
            app.action_error = Some(format!("{action} failed: {e}"));
        }
    }
}

/// Force a full refresh across local, daemon, history, and team state.
fn force_refresh(app: &mut app::App) {
    app.request_refresh();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn failed_alternate_screen_write_preserves_the_dashboard_buffer() -> Result<()> {
        let backend = CrosstermBackend::new(io::Cursor::new(&mut [][..]));
        let options = ratatui::TerminalOptions {
            viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 1, 1)),
        };
        let mut terminal = Terminal::with_options(backend, options)?;
        terminal.current_buffer_mut()[(0, 0)].set_symbol("x");

        let error = redraw_alternate_screen(&mut terminal).unwrap_err();

        assert_eq!(
            error.downcast::<io::Error>()?.kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(terminal.current_buffer_mut()[(0, 0)].symbol(), "x");
        Ok(())
    }

    #[test]
    fn daemon_refresh_runs_in_background_only_when_due() {
        let due = Duration::from_secs(REFRESH_INTERVAL_SECS);

        assert!(should_refresh_daemon(false, due));
        assert!(!should_refresh_daemon(true, due));
        assert!(!should_refresh_daemon(
            false,
            due.checked_sub(Duration::from_millis(1))
                .expect("test duration remains positive")
        ));
    }

    #[test]
    fn team_refresh_runs_in_background_only_when_visible_and_due() {
        let due = Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS);

        assert!(should_refresh_team(app::Tab::Team, false, due));
        assert!(!should_refresh_team(app::Tab::Dashboard, false, due));
        assert!(!should_refresh_team(app::Tab::Team, true, due));
        assert!(!should_refresh_team(
            app::Tab::Team,
            false,
            due.checked_sub(Duration::from_secs(1))
                .expect("test duration remains positive")
        ));
    }

    #[test]
    fn entering_search_mode_invalidates_the_previous_dispatch_key() {
        assert!(search_session_started(false, true));
        assert!(!search_session_started(true, true));
        assert!(!search_session_started(true, false));
    }

    #[test]
    fn inactive_query_is_dispatched_even_when_its_text_matches_the_last_search() {
        assert!(search_needs_dispatch("firefox", "firefox", None));
        assert!(!search_needs_dispatch(
            "firefox",
            "firefox",
            Some(SearchRequestId(1))
        ));
    }

    #[test]
    fn completed_search_suppresses_duplicate_dispatch() {
        let request = SearchRequest::Completed {
            request_id: SearchRequestId(1),
        };

        assert!(!search_needs_dispatch(
            "firefox",
            "firefox",
            Some(request.request_id())
        ));
    }

    #[tokio::test]
    async fn dispatch_clears_results_that_are_no_longer_current() {
        let mut app = app::App::new_detached();
        app.search_results
            .push(crate::package_managers::SyncPackage {
                name: "stale".to_string(),
                version: crate::package_managers::parse_version_or_zero("1"),
                description: "stale result".to_string(),
                repo: "official".to_string(),
                download_size: 0,
                installed: false,
            });
        app.search_error = Some("stale error".to_string());
        app.selected_index = 3;
        let (sender, _receiver) = tokio::sync::mpsc::channel(8);
        let mut next_search_id = 0;

        let mut active_search = Some(dispatch_search(&mut app, "", &sender, &mut next_search_id));
        cancel_search(&mut active_search);

        assert!(app.search_results.is_empty());
        assert!(app.search_error.is_none());
        assert_eq!(app.selected_index, 0);
    }

    #[tokio::test]
    async fn cancelling_search_aborts_its_task() {
        let task = tokio::spawn(std::future::pending());
        let abort_handle = task.abort_handle();
        let mut active_search = Some(SearchRequest::Running {
            request_id: SearchRequestId(1),
            task,
        });

        cancel_search(&mut active_search);
        tokio::task::yield_now().await;

        assert!(active_search.is_none());
        assert!(abort_handle.is_finished());
    }

    #[test]
    fn stale_search_completion_cannot_replace_current_results() {
        let mut app = app::App::new_detached();
        app.search_error = Some("current result".to_string());
        let completion = SearchCompletion {
            request_id: SearchRequestId(1),
            result: Ok(Vec::new()),
        };

        assert!(!apply_search_completion(
            &mut app,
            Some(SearchRequestId(2)),
            completion
        ));
        assert_eq!(app.search_error.as_deref(), Some("current result"));
    }

    #[test]
    fn current_search_completion_is_applied() {
        let mut app = app::App::new_detached();
        let completion = SearchCompletion {
            request_id: SearchRequestId(2),
            result: Err("search unavailable".to_string()),
        };

        assert!(apply_search_completion(
            &mut app,
            Some(SearchRequestId(2)),
            completion
        ));
        assert_eq!(app.search_error.as_deref(), Some("search unavailable"));
    }

    #[test]
    fn mutation_shortcuts_require_confirmation_before_dispatch() {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);

        for (key, expected) in [
            (KeyCode::Char('u'), app::ConfirmationAction::UpdateSystem),
            (KeyCode::Char('c'), app::ConfirmationAction::CleanCache),
            (KeyCode::Char('o'), app::ConfirmationAction::RemoveOrphans),
        ] {
            let mut app = app::App::new_detached();
            assert_eq!(handle_special_key_actions(&mut app, key, &sender), None);
            assert_eq!(app.pending_confirmation, Some(expected.clone()));
            assert_eq!(
                handle_special_key_actions(&mut app, KeyCode::Enter, &sender),
                Some(expected)
            );
            assert!(app.pending_confirmation.is_none());
        }
    }

    #[test]
    fn control_c_quits_instead_of_dispatching_a_dashboard_action() {
        let interrupt = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let update = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);

        assert!(should_quit(interrupt, false));
        assert!(should_quit(interrupt, true));
        assert!(!should_dispatch_key(update));
    }

    #[test]
    fn first_cleanup_error_and_security_audit_summary_cover_branches() {
        first_cleanup_error([Ok(()), Ok(()), Ok(())]).expect("all ok");
        let err = first_cleanup_error([
            Err(io::Error::other("first")),
            Err(io::Error::other("second")),
            Ok(()),
        ])
        .expect_err("first error must win");
        assert!(err.to_string().contains("first"));

        assert_eq!(
            format_security_audit_summary(0),
            "0 reported vulnerabilities"
        );
        assert_eq!(
            format_security_audit_summary(2),
            "2 reported vulnerabilities"
        );
    }

    #[tokio::test]
    async fn spawn_action_and_team_refresh_deliver_results() {
        async fn no_team_status() -> Option<crate::core::env::team::TeamStatus> {
            None
        }

        let mut app = app::App::new_detached();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        spawn_action(&mut app, "audit", &tx, async { Ok("clean".to_string()) });
        assert!(app.action_in_flight);
        assert_eq!(app.action_summary.as_deref(), Some("audit in progress"));
        let (label, outcome) = rx.recv().await.expect("action result");
        assert_eq!(label, "audit");
        assert_eq!(outcome.expect("ok outcome"), "clean");

        let (team_tx, mut team_rx) = tokio::sync::mpsc::channel(1);
        let mut in_flight = false;
        let mut stale = Instant::now()
            .checked_sub(Duration::from_secs(TEAM_REFRESH_INTERVAL_SECS))
            .unwrap_or_else(Instant::now);
        maybe_dispatch_team_refresh(
            app::Tab::Dashboard,
            &mut in_flight,
            &mut stale,
            &team_tx,
            no_team_status,
        );
        assert!(!in_flight);
        maybe_dispatch_team_refresh(
            app::Tab::Team,
            &mut in_flight,
            &mut stale,
            &team_tx,
            no_team_status,
        );
        assert!(in_flight);
        assert!(team_rx.recv().await.expect("team refresh").is_none());

        let mut sec_app = app::App::new_detached().with_tab(app::Tab::Security);
        let (sec_tx, mut sec_rx) = tokio::sync::mpsc::channel(1);
        assert_eq!(
            handle_special_key_actions_with(&mut sec_app, KeyCode::Char('a'), &sec_tx, || async {
                Ok(2)
            }),
            None
        );
        let (sec_label, sec_outcome) = sec_rx.recv().await.expect("security audit result");
        assert_eq!(sec_label, "security audit");
        assert_eq!(
            sec_outcome.expect("security audit ok"),
            "2 reported vulnerabilities"
        );
    }

    #[test]
    fn first_cleanup_error_runs_two_step_init_cleanup_unconditionally() {
        let second_ran;
        let err = first_cleanup_error([Err(io::Error::other("raw mode failed")), {
            second_ran = true;
            Ok(())
        }])
        .expect_err("first error must be returned");
        assert!(second_ran);
        assert!(err.to_string().contains("raw mode failed"));
    }

    #[test]
    fn expire_refresh_timers_resets_daemon_team_and_history_triggers() {
        let mut app = app::App::new_detached().with_tab(app::Tab::Team);
        app.external_refresh_enabled = true;
        force_refresh(&mut app);
        assert!(app.take_refresh_requested());

        let now = Instant::now();
        #[cfg(unix)]
        let mut last_daemon_refresh = now;
        let mut last_team_refresh = now;
        let mut history_requested = false;

        expire_refresh_timers(
            &mut app,
            #[cfg(unix)]
            &mut last_daemon_refresh,
            &mut last_team_refresh,
            &mut history_requested,
        );

        #[cfg(unix)]
        assert!(should_refresh_daemon(false, last_daemon_refresh.elapsed()));
        assert!(should_refresh_team(
            app::Tab::Team,
            false,
            last_team_refresh.elapsed()
        ));
        assert!(!history_requested);

        app.current_tab = app::Tab::Dashboard;
        expire_refresh_timers(
            &mut app,
            #[cfg(unix)]
            &mut last_daemon_refresh,
            &mut last_team_refresh,
            &mut history_requested,
        );
        assert!(history_requested);
    }

    #[test]
    fn apply_history_result_records_errors_and_clears_them_on_success() {
        let mut app = app::App::new_detached();
        apply_history_result(&mut app, Err("corrupt history".to_string()));
        assert!(!app.history_loaded);
        assert_eq!(app.history_error.as_deref(), Some("corrupt history"));

        apply_history_result(&mut app, Ok(Vec::new()));
        assert!(app.history_loaded);
        assert!(app.history_error.is_none());
    }

    #[test]
    fn next_wakeup_deadline_selects_earliest_active_timer() {
        let now = Instant::now();
        let mut app = app::App::new_detached().with_tab(app::Tab::Packages);
        app.search_mode = true;
        app.search_query = "rg".to_string();
        app.last_query_change = now;

        let debounce = next_wakeup_deadline(
            &app,
            "",
            None,
            true,
            true,
            true,
            #[cfg(unix)]
            true,
            #[cfg(unix)]
            now,
            true,
            now,
        );
        assert_eq!(
            debounce,
            Some(now + Duration::from_millis(SEARCH_DEBOUNCE_MS))
        );

        app.search_mode = false;
        let idle = next_wakeup_deadline(
            &app,
            "",
            None,
            true,
            true,
            true,
            #[cfg(unix)]
            true,
            #[cfg(unix)]
            now,
            true,
            now,
        );
        assert_eq!(idle, None);
    }

    #[tokio::test]
    async fn dispatch_local_refresh_only_runs_for_local_data_tabs() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        assert!(!dispatch_local_refresh(app::Tab::Packages, None, &tx));
        assert!(!dispatch_local_refresh(app::Tab::Runtimes, None, &tx));
        assert!(!dispatch_local_refresh(app::Tab::Activity, None, &tx));

        assert!(dispatch_local_refresh(app::Tab::Dashboard, None, &tx));
        let completion = rx.recv().await.expect("dashboard metrics completion");
        assert!(completion.is_metrics);
        assert!(matches!(
            completion.update,
            Some(app::LocalRefresh::SystemMetrics { .. })
        ));
    }

    struct FailingWriter;

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("write failed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    fn test_terminal(backend: CrosstermBackend<TuiWriter>) -> io::Result<TuiTerminal> {
        Terminal::with_options(
            backend,
            ratatui::TerminalOptions {
                viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 80, 24)),
            },
        )
    }

    struct CountingActionRunner {
        count: Arc<std::sync::atomic::AtomicUsize>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl CountingActionRunner {
        fn new(
            count: Arc<std::sync::atomic::AtomicUsize>,
            notify: Arc<tokio::sync::Notify>,
        ) -> Self {
            Self { count, notify }
        }

        fn noop() -> Self {
            Self {
                count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                notify: Arc::new(tokio::sync::Notify::new()),
            }
        }
    }
    impl TerminalActionRunner for CountingActionRunner {
        fn run<'a>(
            &'a mut self,
            _terminal: &'a mut TuiTerminal,
            _app: &'a mut app::App,
            _action: app::ConfirmationAction,
        ) -> ActionFuture<'a> {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.notify.notify_one();
            Box::pin(async { Ok(()) })
        }
    }

    fn scripted_input_worker(
        rx: std::sync::mpsc::Receiver<Event>,
    ) -> io::Result<TerminalInputWorker> {
        let pending: Arc<std::sync::Mutex<Option<Event>>> = Arc::new(std::sync::Mutex::new(None));
        let poll_pending = Arc::clone(&pending);
        TerminalInputWorker::spawn_with(
            move |_| match rx.recv_timeout(Duration::from_millis(5)) {
                Ok(ev) => {
                    *poll_pending.lock().expect("pending lock") = Some(ev);
                    Ok(true)
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(false),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(Duration::from_millis(5));
                    Ok(false)
                }
            },
            move || {
                let ev = pending
                    .lock()
                    .expect("pending lock")
                    .take()
                    .expect("polled event");
                Ok(ev)
            },
        )
    }

    #[tokio::test]
    async fn run_tui_with_app_rejects_unattended_terminal() {
        if !console::user_attended() {
            let err = run_tui_with_app(app::App::new_detached())
                .await
                .expect_err("unattended terminal must be rejected");
            assert!(err.to_string().contains("interactive terminal"));
        }
    }

    #[tokio::test]
    async fn run_tui_with_handles_setup_cleanup_and_panic_paths() {
        let mut app = app::App::new_detached();
        io::Write::flush(&mut FailingWriter).expect_err("flush must fail");

        let err = run_tui_with(
            &mut app,
            false,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(test_terminal),
                spawn_input: Box::new(|| Err(io::Error::other("unused"))),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect_err("unattended must fail");
        assert!(err.to_string().contains("interactive terminal"));

        let alt_err = run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Err(io::Error::other("raw cleanup failed"))),
                make_writer: Box::new(|| Box::new(FailingWriter)),
                create_terminal: Box::new(|_| Err(io::Error::other("unreachable"))),
                spawn_input: Box::new(|| Err(io::Error::other("unreachable"))),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect_err("alternate screen write must fail");
        assert!(alt_err.to_string().contains("write failed"));

        let alt_err_clean = run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(FailingWriter)),
                create_terminal: Box::new(|_| Err(io::Error::other("unreachable"))),
                spawn_input: Box::new(|| Err(io::Error::other("unreachable"))),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect_err("alternate screen write must fail with clean raw cleanup");
        assert!(alt_err_clean.to_string().contains("write failed"));

        let init_err = run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Err(io::Error::other("raw cleanup failed"))),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(|_| Err(io::Error::other("terminal init failed"))),
                spawn_input: Box::new(|| Err(io::Error::other("unreachable"))),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect_err("terminal init must fail");
        assert!(init_err.to_string().contains("terminal init failed"));

        let init_err_clean = run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(|_| Err(io::Error::other("terminal init failed"))),
                spawn_input: Box::new(|| Err(io::Error::other("unreachable"))),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect_err("terminal init must fail with clean cleanup");
        assert!(init_err_clean.to_string().contains("terminal init failed"));

        let panic_res = std::panic::AssertUnwindSafe(run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(test_terminal),
                spawn_input: Box::new(|| -> io::Result<TerminalInputWorker> { panic!("tui boom") }),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Err(anyhow::anyhow!("restore failed"))),
            },
        ))
        .catch_unwind()
        .await;
        assert!(panic_res.is_err());
    }

    #[tokio::test]
    async fn terminal_input_worker_handles_events_pause_resume_and_poll_errors() {
        #[expect(clippy::unnecessary_wraps)]
        fn resize_event() -> io::Result<Event> {
            Ok(Event::Resize(1, 1))
        }

        let _ = TerminalInputWorker::spawn();

        let mut err_worker =
            TerminalInputWorker::spawn_with(|_| Err(io::Error::other("poll failed")), resize_event)
                .expect("spawn poll-error worker");
        let err = err_worker
            .event_rx
            .recv()
            .await
            .expect("error event")
            .expect_err("poll error");
        assert!(err.to_string().contains("poll failed"));
        err_worker.pause().await;

        let (buffered_ready_tx, buffered_ready_rx) = std::sync::mpsc::channel();
        let buffered_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let buffered_polls_poll = Arc::clone(&buffered_polls);
        let mut buffered_worker = TerminalInputWorker::spawn_with(
            move |_| {
                if buffered_polls_poll.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(true)
                } else {
                    let _ = buffered_ready_tx.send(());
                    std::thread::sleep(Duration::from_millis(30));
                    Ok(false)
                }
            },
            resize_event,
        )
        .expect("spawn buffered worker");
        buffered_ready_rx.recv().expect("buffered event queued");
        buffered_worker.pause().await;
        drop(buffered_worker);

        let (tx, rx) = std::sync::mpsc::channel();
        let mut worker = scripted_input_worker(rx).expect("scripted worker");
        tx.send(Event::Resize(80, 24)).expect("send resize");
        assert!(matches!(
            worker.event_rx.recv().await,
            Some(Ok(Event::Resize(80, 24)))
        ));
        worker.pause().await;
        worker.resume();
        worker.pause().await;
        drop(worker);

        let noisy = TerminalInputWorker::spawn_with(|_| Ok(true), resize_event).expect("ok");
        drop(noisy);
    }

    #[tokio::test]
    async fn history_and_local_refresh_workers_report_errors_and_panics() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        spawn_history_refresh(&tx).expect("spawn default history");
        let _ = rx.recv().await;

        spawn_history_refresh_with(&tx, || Ok(Vec::new())).expect("ok history");
        assert!(rx.recv().await.expect("ok result").is_ok());

        spawn_history_refresh_with(&tx, || Err(anyhow::anyhow!("corrupt"))).expect("err history");
        assert!(
            rx.recv()
                .await
                .expect("err result")
                .expect_err("history error")
                .contains("corrupt")
        );

        spawn_history_refresh_with(&tx, || panic!("history boom")).expect("panic history");
        assert_eq!(
            rx.recv()
                .await
                .expect("panic result")
                .expect_err("panic error"),
            "Package history worker panicked"
        );

        let spawn_err = finish_history_spawn::<()>(Err(io::Error::other("spawn denied")))
            .expect_err("spawn error");
        assert!(spawn_err.contains("spawn denied"));

        let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(2);
        assert!(dispatch_local_refresh_with(
            app::Tab::Security,
            None,
            &local_tx,
            |_, _| panic!("local boom")
        ));
        let completion = local_rx.recv().await.expect("local panic completion");
        assert!(!completion.is_metrics);
        assert!(completion.update.is_none());
    }

    #[tokio::test]
    async fn run_app_event_loop_covers_refreshes_actions_search_and_quit() {
        let press = |code| Event::Key(KeyEvent::new(code, KeyModifiers::NONE));

        let mut app = app::App::new_detached();
        app.external_refresh_enabled = true;
        app.last_tick = Instant::now()
            .checked_sub(Duration::from_secs(REFRESH_INTERVAL_SECS))
            .unwrap_or_else(Instant::now);
        app.last_update = Instant::now()
            .checked_sub(Duration::from_secs(METRICS_REFRESH_INTERVAL_SECS))
            .unwrap_or_else(Instant::now);

        let (event_tx, event_rx) = std::sync::mpsc::channel();
        let history_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let history_calls_hook = Arc::clone(&history_calls);
        let action_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let action_count_hook = Arc::clone(&action_count);
        let history_first_done = Arc::new(tokio::sync::Notify::new());
        let history_first_hook = Arc::clone(&history_first_done);
        let history_second_done = Arc::new(tokio::sync::Notify::new());
        let history_second_hook = Arc::clone(&history_second_done);
        let action_done = Arc::new(tokio::sync::Notify::new());
        let action_done_hook = Arc::clone(&action_done);
        let audit_done = Arc::new(tokio::sync::Notify::new());
        let audit_done_hook = Arc::clone(&audit_done);
        let team_done = Arc::new(tokio::sync::Notify::new());
        let team_done_hook = Arc::clone(&team_done);

        let feeder = tokio::spawn(async move {
            history_first_done.notified().await;
            let _ = event_tx.send(Event::Resize(80, 24));
            let _ = event_tx.send(Event::FocusGained);
            let _ = event_tx.send(Event::Key(KeyEvent::new(
                KeyCode::Char('x'),
                KeyModifiers::CONTROL,
            )));
            let _ = event_tx.send(press(KeyCode::Char('u')));
            let _ = event_tx.send(press(KeyCode::Enter));
            action_done.notified().await;
            let _ = event_tx.send(press(KeyCode::Char('4')));
            let _ = event_tx.send(press(KeyCode::Char('r')));
            let _ = event_tx.send(press(KeyCode::Char('a')));
            audit_done.notified().await;
            let _ = event_tx.send(press(KeyCode::Char('6')));
            team_done.notified().await;
            let _ = event_tx.send(press(KeyCode::Char('2')));
            let _ = event_tx.send(press(KeyCode::Char('/')));
            let _ = event_tx.send(press(KeyCode::Char('a')));
            tokio::time::sleep(Duration::from_millis(SEARCH_DEBOUNCE_MS + 60)).await;
            let _ = event_tx.send(press(KeyCode::Esc));
            let _ = event_tx.send(press(KeyCode::Char('5')));
            history_second_done.notified().await;
            let _ = event_tx.send(Event::FocusGained);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = event_tx.send(press(KeyCode::Char('q')));
        });

        run_tui_with(
            &mut app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(test_terminal),
                spawn_input: Box::new(move || scripted_input_worker(event_rx)),
                spawn_history: Box::new(move |tx: &tokio::sync::mpsc::Sender<HistoryResult>| {
                    if history_calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                        history_first_hook.notify_one();
                        Err("history unavailable".to_string())
                    } else {
                        let _ = tx.try_send(Ok(Vec::new()));
                        history_second_hook.notify_one();
                        Ok(())
                    }
                }),
                fetch_team: Box::new(move || {
                    let team_done_hook = Arc::clone(&team_done_hook);
                    Box::pin(async move {
                        team_done_hook.notify_one();
                        Some(crate::core::env::team::TeamStatus {
                            format_version:
                                crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
                            config: crate::core::env::team::TeamConfig {
                                team_id: "fleet".to_string(),
                                name: "Test Fleet".to_string(),
                                ..Default::default()
                            },
                            lock_hash: String::new(),
                            members: Vec::new(),
                            updated_at: 0,
                        })
                    })
                }),
                run_audit: Box::new(move || {
                    let audit_done_hook = Arc::clone(&audit_done_hook);
                    Box::pin(async move {
                        audit_done_hook.notify_one();
                        Ok(0)
                    })
                }),
                run_action: Box::new(CountingActionRunner::new(
                    action_count_hook,
                    action_done_hook,
                )),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect("run_tui_with must exit cleanly");
        feeder.await.expect("feeder task");

        assert!(app.history_loaded);
        assert!(app.security_policy.is_some());
        assert!(app.team_status_is_remote);
        assert_eq!(
            app.action_summary.as_deref(),
            Some("security audit: 0 reported vulnerabilities")
        );
        assert!(history_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(action_count.load(Ordering::SeqCst), 1);

        let mut idle_app = app::App::new_detached().with_tab(app::Tab::Packages);
        let (idle_tx, idle_rx) = std::sync::mpsc::channel();
        let idle_feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = idle_tx.send(press(KeyCode::Char('q')));
        });
        run_tui_with(
            &mut idle_app,
            true,
            TerminalHooks {
                enable_raw: Box::new(|| Ok(())),
                disable_raw: Box::new(|| Ok(())),
                make_writer: Box::new(|| Box::new(Vec::<u8>::new())),
                create_terminal: Box::new(test_terminal),
                spawn_input: Box::new(move || scripted_input_worker(idle_rx)),
                spawn_history: Box::new(|_: &tokio::sync::mpsc::Sender<HistoryResult>| Ok(())),
                fetch_team: Box::new(|| Box::pin(async { None })),
                run_audit: Box::new(|| Box::pin(async { Ok(0) })),
                run_action: Box::new(CountingActionRunner::noop()),
                restore: Box::new(|_: &mut TuiTerminal| Ok(())),
            },
        )
        .await
        .expect("idle run_tui_with must exit cleanly");
        idle_feeder.await.expect("idle feeder task");
    }
}
