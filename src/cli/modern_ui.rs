//! Terminal progress and status output.

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use owo_colors::OwoColorize;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Rendering policy for long-running commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OutputMode {
    /// Suppress progress decoration while preserving results and errors.
    Quiet,
    /// Emit stable, non-animated status lines for redirected output.
    Plain,
    /// Render animated progress in an attended terminal.
    Interactive,
    /// Stream subprocess output live in addition to writing its log.
    Verbose,
}

static OUTPUT_MODE: AtomicU8 = AtomicU8::new(OutputMode::Plain as u8);
/// Process-wide registry for every live progress lane. Attaching lanes here
/// (instead of leaving them standalone) lets [`quiesce_terminal`] hide the
/// whole family at once when an interactive prompt such as a PKGBUILD review
/// or an ALPM dialog must own the terminal.
static PROGRESS_REGISTRY: OnceLock<MultiProgress> = OnceLock::new();
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputStream {
    Stdout,
    Stderr,
}

struct DeferredLine {
    stream: OutputStream,
    line: String,
}

struct QuiesceState {
    count: usize,
    deferred: Vec<DeferredLine>,
}

/// Refcount of active [`TerminalQuiesceGuard`]s and the FIFO queue of final
/// lines rendered while quiesced, protected under one mutex so a line can
/// never be enqueued after the final guard has already drained the queue.
static QUIESCE_STATE: Mutex<QuiesceState> = Mutex::new(QuiesceState {
    count: 0,
    deferred: Vec::new(),
});

fn lock_quiesce_state() -> MutexGuard<'static, QuiesceState> {
    QUIESCE_STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hide_progress(progress: &MultiProgress) {
    let _ = progress.clear();
    progress.set_draw_target(ProgressDrawTarget::hidden());
}

/// Hide leftover live bar rows after a finished parallel batch, then restore
/// stderr drawing in interactive mode so later Checking spinners can attach.
#[cfg(feature = "arch")]
pub(crate) fn clear_live_progress() {
    let state = lock_quiesce_state();
    if state.count > 0 {
        return;
    }
    let progress = progress_registry();
    hide_progress(progress);
    if output_mode() == OutputMode::Interactive {
        progress.set_draw_target(ProgressDrawTarget::stderr());
    }
}

/// Suppress live progress drawing while an interactive prompt owns the
/// terminal.
///
/// Final result lines raised during the quiesce are buffered and printed once
/// the last guard drops, so multi-line output cannot be overwritten by a
/// redrawn spinner.
#[must_use]
pub fn quiesce_terminal() -> TerminalQuiesceGuard {
    let mut state = lock_quiesce_state();
    state.count += 1;
    if state.count == 1 {
        hide_progress(progress_registry());
    }
    TerminalQuiesceGuard { _private: () }
}

/// RAII handle from [`quiesce_terminal`]; restores progress drawing and
/// flushes deferred lines when the final guard drops.
pub struct TerminalQuiesceGuard {
    _private: (),
}

impl Drop for TerminalQuiesceGuard {
    fn drop(&mut self) {
        let mut state = lock_quiesce_state();
        state.count = state.count.saturating_sub(1);
        if state.count != 0 {
            return;
        }
        let flushed = std::mem::take(&mut state.deferred);
        for entry in flushed {
            write_stream_line(entry.stream, &entry.line);
        }
        if output_mode() == OutputMode::Interactive {
            progress_registry().set_draw_target(ProgressDrawTarget::stderr());
        }
    }
}

#[cfg(test)]
pub(crate) fn deferred_snapshot_for_test() -> Vec<(OutputStream, String)> {
    lock_quiesce_state()
        .deferred
        .iter()
        .map(|entry| (entry.stream, entry.line.clone()))
        .collect()
}

fn progress_registry() -> &'static MultiProgress {
    PROGRESS_REGISTRY.get_or_init(MultiProgress::new)
}

/// Attach a lane to the process-wide progress registry so quiescing can hide
/// it together with every other live lane.
///
/// Lanes are visible only in [`OutputMode::Interactive`]; every other mode
/// receives an invisible bar so callers drive one code path regardless of
/// policy while redirected or quiet output stays free of animation and ANSI.
///
/// The incoming bar is detached from its constructor draw target before it
/// joins the registry. Leaving stderr attached draws one copy of the spinner
/// as a standalone bar and a second copy through `MultiProgress`.
pub(crate) fn register_spinner(bar: ProgressBar) -> ProgressBar {
    bar.set_draw_target(ProgressDrawTarget::hidden());
    if output_mode() != OutputMode::Interactive {
        return bar;
    }
    progress_registry().add(bar)
}

fn write_stream_line(stream: OutputStream, line: &str) {
    match stream {
        OutputStream::Stdout => {
            #[cfg(test)]
            if let Some(term) = tests::recorded_stdout_terminal() {
                let _ = indicatif::TermLike::write_line(&term, line);
                return;
            }
            println!("{line}");
        }
        OutputStream::Stderr => eprintln!("{line}"),
    }
}

/// Print `line` to `stream`, or buffer it while a terminal quiesce is active.
///
/// Visible interactive progress suspends live spinners for the write so
/// `stdout` lines always write to `stdout` and warnings/errors always reach
/// `stderr` without `MultiProgress::println` misrouting `stdout` onto the
/// `stderr` progress draw target.
pub(crate) fn emit_or_defer_to(stream: OutputStream, line: String) {
    {
        let mut state = lock_quiesce_state();
        if state.count > 0 {
            state.deferred.push(DeferredLine { stream, line });
            return;
        }
    }
    if output_mode() == OutputMode::Interactive && !progress_registry().is_hidden() {
        progress_registry().suspend(|| write_stream_line(stream, &line));
    } else {
        write_stream_line(stream, &line);
    }
}

/// Print `line` to `stdout`, or buffer it while a terminal quiesce is active.
pub(crate) fn emit_or_defer(line: String) {
    emit_or_defer_to(OutputStream::Stdout, line);
}

const fn output_mode_for(verbose: u8, quiet: bool, terminal: bool) -> OutputMode {
    if quiet {
        OutputMode::Quiet
    } else if verbose > 0 {
        OutputMode::Verbose
    } else if terminal {
        OutputMode::Interactive
    } else {
        OutputMode::Plain
    }
}

/// Configure process-wide rendering before command dispatch.
pub fn configure_output(verbose: u8, quiet: bool) {
    let mode = output_mode_for(verbose, quiet, std::io::stderr().is_terminal());
    OUTPUT_MODE.store(mode as u8, Ordering::Relaxed);
    #[cfg(test)]
    tests::clear_recorded_stdout_terminal();

    console::set_colors_enabled(crate::cli::style::colors_enabled());
    console::set_colors_enabled_stderr(crate::cli::style::colors_enabled_for_stderr());
}

/// Current rendering policy.
#[must_use]
pub fn output_mode() -> OutputMode {
    match OUTPUT_MODE.load(Ordering::Relaxed) {
        0 => OutputMode::Quiet,
        2 => OutputMode::Interactive,
        3 => OutputMode::Verbose,
        _ => OutputMode::Plain,
    }
}

/// Progress display for one long-running AUR build.
pub struct AurBuildProgress {
    progress: Option<ProgressBar>,
    package: String,
    started: Instant,
    mode: OutputMode,
}

impl AurBuildProgress {
    /// Replace the live build indicator with a concise terminal result.
    pub fn finish(mut self, success: bool) {
        if let Some(progress) = self.progress.take() {
            progress.finish_and_clear();
        }

        if self.mode == OutputMode::Quiet {
            return;
        }

        let elapsed = format_duration(self.started.elapsed());
        let line = if success {
            if crate::cli::style::colors_enabled() {
                format!(
                    "  {} {} {}",
                    "◆".green().bold(),
                    format!("Built {}", self.package).cyan().bold(),
                    format!("in {elapsed}").dimmed()
                )
            } else {
                format!("  OK Built {} in {elapsed}", self.package)
            }
        } else if crate::cli::style::colors_enabled() {
            format!(
                "  {} {} {}",
                "◆".red().bold(),
                format!("Build failed {}", self.package).red(),
                format!("after {elapsed}").dimmed()
            )
        } else {
            format!("  X Build failed {} after {elapsed}", self.package)
        };
        emit_or_defer(line);
    }
}

impl Drop for AurBuildProgress {
    fn drop(&mut self) {
        if let Some(progress) = self.progress.take() {
            progress.finish_and_clear();
        }
    }
}

/// Start a compact, multi-build-safe AUR "forge" indicator.
#[must_use]
#[expect(clippy::expect_used)]
pub fn aur_build_progress(package: &str, log_path: &Path) -> AurBuildProgress {
    // Package names and log paths reach raw terminal lines and lane prefixes.
    let package = crate::cli::style::sanitize_terminal_text(package);
    let package = package.as_str();
    let log_display = crate::cli::style::sanitize_terminal_text(&log_path.display().to_string());
    let mode = output_mode();
    let progress = match mode {
        OutputMode::Interactive => {
            let progress = register_spinner(ProgressBar::new_spinner());
            let template = if crate::cli::style::colors_enabled() {
                "  {spinner:.magenta.bold} {prefix:.cyan.bold}  {msg:.dim}  {elapsed_precise:.blue}"
            } else {
                "  {spinner} {prefix}  {msg}  {elapsed_precise}"
            };
            progress.set_style(
                ProgressStyle::default_spinner()
                    .template(template)
                    .expect("static AUR build template")
                    .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
            );
            progress.set_prefix(package.to_string());
            progress.set_message("compiling source package");
            progress.enable_steady_tick(Duration::from_millis(80));
            Some(progress)
        }
        OutputMode::Verbose => {
            emit_or_defer(format!(
                "  Building {package} (verbose output; log: {log_display})"
            ));
            None
        }
        OutputMode::Plain => {
            emit_or_defer(format!(
                "  + Building {package} from AUR (log: {log_display})"
            ));
            None
        }
        OutputMode::Quiet => None,
    };

    AurBuildProgress {
        progress,
        package: package.to_string(),
        started: Instant::now(),
        mode,
    }
}

pub(crate) fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        let hours = seconds / 3_600;
        let minutes = (seconds % 3_600) / 60;
        format!("{hours}h {minutes:02}m {:02}s", seconds % 60)
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// MODERN PROGRESS INDICATORS
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Modern spinner with contextual message (bun-style)
#[must_use]
#[expect(clippy::expect_used, clippy::literal_string_with_formatting_args)]
pub fn modern_spinner(phase: &str, action: &str) -> ProgressBar {
    let mode = output_mode();
    if mode == OutputMode::Quiet {
        return ProgressBar::hidden();
    }

    let pb = register_spinner(ProgressBar::new_spinner());
    let colored = crate::cli::style::colors_enabled_for_stderr();

    // Bun-style dots spinner when Unicode is enabled, ASCII fallback otherwise.
    let tick_chars = if crate::cli::style::use_unicode() {
        "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    } else {
        "-\\|/"
    };
    let template = if colored {
        "{spinner:.blue.bold} {msg}"
    } else {
        "{spinner} {msg}"
    };

    pb.set_style(
        ProgressStyle::default_spinner()
            .template(template)
            .expect("static template")
            .tick_chars(tick_chars),
    );

    let phase = crate::cli::style::sanitize_terminal_text(phase);
    let action = crate::cli::style::sanitize_terminal_text(action);
    let msg = if colored {
        format!("{} {}", phase.dimmed(), action)
    } else {
        format!("{phase} {action}")
    };

    pb.set_message(msg);
    if mode == OutputMode::Interactive && !pb.is_hidden() {
        pb.enable_steady_tick(Duration::from_millis(80));
    }
    pb
}

/// Finish spinner with success
pub fn finish_success(pb: &ProgressBar, phase: &str, result: &str) {
    // Animation is transient terminal state. Clear it before writing the
    // completed status as a durable line; a visible finished bar is redrawn
    // whenever a prompt or subprocess suspends the shared MultiProgress.
    pb.finish_and_clear();
    print_finished_step(phase, result);
}

/// Durable completion line for a phase that had no parent spinner, or whose
/// spinner already cleared.
pub fn print_finished_step(phase: &str, result: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let phase = crate::cli::style::sanitize_terminal_text(phase);
    let result = crate::cli::style::sanitize_terminal_text(result);
    let message = if crate::cli::style::colors_enabled() {
        format!("{} {} {}", "✓".green().bold(), phase.dimmed(), result)
    } else {
        format!("✓ {phase} {result}")
    };
    emit_or_defer(message);
}

/// Finish spinner with info message
pub fn finish_info(pb: &ProgressBar, msg: &str) {
    let msg = crate::cli::style::sanitize_terminal_text(msg);
    let message = if crate::cli::style::colors_enabled() {
        format!("{} {}", "·".blue(), msg.dimmed())
    } else {
        format!("· {msg}")
    };
    pb.finish_and_clear();
    if output_mode() != OutputMode::Quiet {
        emit_or_defer(message);
    }
}

/// Finish spinner and clear (for phases that don't need final status)
pub fn finish_clear(pb: &ProgressBar) {
    pb.finish_and_clear();
}

/// One check-lane result: `official  3  0.41s` or `aur  up to date`.
pub fn print_source_lane(lane: &str, count: usize, elapsed: std::time::Duration) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let lane = crate::cli::style::sanitize_terminal_text(lane);
    let lane = lane.as_str();
    let elapsed_text = format!("{:.2}s", elapsed.as_secs_f64());
    let line = if crate::cli::style::colors_enabled() {
        let palette = crate::cli::chrome::palette();
        let lane_rgb = if lane.eq_ignore_ascii_case("aur") {
            palette.magenta
        } else {
            palette.cyan
        };
        let detail = if count == 0 {
            "up to date"
                .truecolor(palette.muted.r, palette.muted.g, palette.muted.b)
                .to_string()
        } else {
            format!(
                "{}  {}",
                count
                    .to_string()
                    .truecolor(lane_rgb.r, lane_rgb.g, lane_rgb.b)
                    .bold(),
                elapsed_text.dimmed()
            )
        };
        format!(
            "  {}  {:<10}  {detail}",
            crate::cli::chrome::rail(),
            lane.truecolor(lane_rgb.r, lane_rgb.g, lane_rgb.b)
        )
    } else if count == 0 {
        format!("  |  {lane:<10}  up to date")
    } else {
        format!("  |  {lane:<10}  {count}  {elapsed_text}")
    };
    emit_or_defer(line);
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// HEADERS & SECTIONS
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

pub(crate) fn accent_bar() -> String {
    crate::cli::chrome::accent_rail()
}

pub(crate) fn phase_header_text(phase: &str, context: &str) -> String {
    let phase = crate::cli::style::sanitize_terminal_text(phase);
    let context = crate::cli::style::sanitize_terminal_text(context);
    if crate::cli::style::colors_enabled() {
        format!(
            "\n  {} {}\n    {}",
            accent_bar(),
            crate::cli::chrome::gradient_text(&phase),
            context.dimmed()
        )
    } else {
        format!("\n  | {phase}\n    {context}")
    }
}

/// Max packages listed before a remainder count, shared by update/search.
pub(crate) const SUMMARY_LIST_CAP: usize = 15;

#[must_use]
pub fn is_verbose() -> bool {
    output_mode() == OutputMode::Verbose
}

/// Print a phase header (install, update, etc.).
///
/// The `icon` argument is kept so call sites stay stable. Headers use a
/// vertical rail and a gradient phase word.
pub fn print_phase_header(_icon: &str, phase: &str, context: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    emit_or_defer(phase_header_text(phase, context));
}

/// Print a minimal section divider
pub fn print_section(label: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let label = crate::cli::style::sanitize_terminal_text(label);
    let line = if crate::cli::style::colors_enabled() {
        format!("\n  {} {}", accent_bar(), label.bold())
    } else {
        format!("\n  | {label}")
    };
    emit_or_defer(line);
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// STATUS MESSAGES
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Success state - clean checkmark with message
pub fn print_success(msg: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let msg = crate::cli::style::sanitize_terminal_multiline(msg);
    let line = if crate::cli::style::colors_enabled() {
        format!("\n  {} {}\n", "✓".green().bold(), msg.bold())
    } else {
        format!("\n  ✓ {msg}\n")
    };
    emit_or_defer(line);
}

/// Success with package list
pub fn print_success_with_packages(msg: &str, packages: &[String]) {
    use std::fmt::Write as _;

    if output_mode() == OutputMode::Quiet {
        return;
    }
    let msg = crate::cli::style::sanitize_terminal_multiline(msg);
    let mut output = String::new();
    let _ = writeln!(output);
    if crate::cli::style::colors_enabled() {
        let _ = writeln!(output, "  {} {}", "✓".green().bold(), msg.bold());
    } else {
        let _ = writeln!(output, "  ✓ {msg}");
    }

    // Show up to 10 packages, then summarize
    let show_limit = 10;
    for pkg in packages.iter().take(show_limit) {
        let pkg = crate::cli::style::sanitize_terminal_text(pkg);
        if crate::cli::style::colors_enabled() {
            let _ = writeln!(output, "    {} {}", "·".dimmed(), pkg.cyan());
        } else {
            let _ = writeln!(output, "    · {pkg}");
        }
    }

    if packages.len() > show_limit {
        if crate::cli::style::colors_enabled() {
            let _ = writeln!(
                output,
                "    {} {} more packages",
                "·".dimmed(),
                (packages.len() - show_limit).to_string().dimmed()
            );
        } else {
            let _ = writeln!(
                output,
                "    · {} more packages",
                packages.len() - show_limit
            );
        }
    }
    emit_or_defer(output);
}

/// Error state - clean X with message (routed to `stderr`).
pub fn print_error(msg: &str) {
    let msg = crate::cli::style::sanitize_terminal_multiline(msg);
    let line = if crate::cli::style::colors_enabled_for_stderr() {
        format!("\n  {} {}\n", "✗".red().bold(), msg)
    } else {
        format!("\n  ✗ {msg}\n")
    };
    emit_or_defer_to(OutputStream::Stderr, line);
}

/// Warning state - subtle warning indicator (routed to `stderr`).
pub fn print_warning(msg: &str) {
    let msg = crate::cli::style::sanitize_terminal_multiline(msg);
    let line = if crate::cli::style::colors_enabled_for_stderr() {
        format!("\n  {} {}\n", "!".yellow().bold(), msg)
    } else {
        format!("\n  ! {msg}\n")
    };
    emit_or_defer_to(OutputStream::Stderr, line);
}

/// Info message - neutral informational
pub fn print_info(msg: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let msg = crate::cli::style::sanitize_terminal_multiline(msg);
    let line = if crate::cli::style::colors_enabled() {
        format!("  {} {}", "·".blue(), msg.dimmed())
    } else {
        format!("  · {msg}")
    };
    emit_or_defer(line);
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// UPDATE OPERATIONS
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Print update summary (pnpm-style)
pub fn print_update_summary(updates: &[crate::package_managers::types::UpdateInfo]) {
    use std::fmt::Write as _;

    if output_mode() == OutputMode::Quiet {
        return;
    }
    let mut output = String::new();
    let _ = writeln!(output);

    let total = updates.len();
    if crate::cli::style::colors_enabled() {
        let _ = writeln!(
            output,
            "  {} {} {}",
            accent_bar(),
            total.to_string().bold(),
            if total == 1 {
                "update available"
            } else {
                "updates available"
            }
            .dimmed()
        );
    } else {
        let _ = writeln!(
            output,
            "  | {total} {}",
            if total == 1 {
                "update available"
            } else {
                "updates available"
            }
        );
    }

    let _ = writeln!(output);

    // Group by source
    let official_count = updates
        .iter()
        .filter(|u| !u.repo.eq_ignore_ascii_case("aur"))
        .count();
    let aur_count = updates
        .iter()
        .filter(|u| u.repo.eq_ignore_ascii_case("aur"))
        .count();

    if official_count > 0 {
        if crate::cli::style::colors_enabled() {
            let _ = writeln!(
                output,
                "    {} official packages",
                official_count.to_string().cyan()
            );
        } else {
            let _ = writeln!(output, "    {official_count} official packages");
        }
    }

    if aur_count > 0 {
        if crate::cli::style::colors_enabled() {
            let _ = writeln!(
                output,
                "    {} AUR packages",
                aur_count.to_string().magenta()
            );
        } else {
            let _ = writeln!(output, "    {aur_count} AUR packages");
        }
    }

    let _ = writeln!(output);

    // Show sample of updates (up to 15), one line each with the source
    // badge inline so long update lists stay scannable.
    let display_limit = SUMMARY_LIST_CAP;
    for update in updates.iter().take(display_limit) {
        let label = crate::package_managers::types::qualified_package_name(
            &update.name,
            update.architecture.as_deref(),
        );
        let name = crate::cli::style::sanitize_terminal_text(&label);
        let old_version = crate::cli::style::sanitize_terminal_text(&update.old_version);
        let new_version = crate::cli::style::sanitize_terminal_text(&update.new_version);
        let repo = crate::cli::style::sanitize_terminal_text(&update.repo);

        if crate::cli::style::colors_enabled() {
            let repo_badge = if update.repo.eq_ignore_ascii_case("aur") {
                "aur".magenta().to_string()
            } else {
                repo.as_str().dimmed().to_string()
            };

            let _ = writeln!(
                output,
                "    {} {} {} {} {}",
                name.cyan(),
                old_version.dimmed(),
                "→".dimmed(),
                new_version.green(),
                repo_badge
            );
        } else {
            let _ = writeln!(output, "    {name} {old_version} → {new_version} ({repo})");
        }
    }

    if updates.len() > display_limit {
        let _ = writeln!(output);
        if crate::cli::style::colors_enabled() {
            let _ = writeln!(
                output,
                "    {} and {} more",
                "·".dimmed(),
                (updates.len() - display_limit).to_string().dimmed()
            );
        } else {
            let _ = writeln!(output, "    · and {} more", updates.len() - display_limit);
        }
    }

    emit_or_defer(output);
}

/// Print "up to date" status
pub fn print_up_to_date() {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let line = if crate::cli::style::colors_enabled() {
        format!(
            "\n  {} {}\n",
            crate::cli::chrome::accent_rail(),
            "System is up to date".green().bold()
        )
    } else {
        "\n  | System is up to date\n".to_string()
    };
    emit_or_defer(line);
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// AUR-SPECIFIC
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// One-line AUR identity. The PKGBUILD itself is opt-in at review time.
pub fn print_aur_package_info(name: &str, version: &str, _description: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    emit_or_defer(aur_package_info_line(name, version));
}

pub(crate) fn aur_package_info_line(name: &str, version: &str) -> String {
    let name = crate::cli::style::sanitize_terminal_text(name);
    let version = crate::cli::style::sanitize_terminal_text(version);
    if crate::cli::style::colors_enabled() {
        format!(
            "  {}  {}  {}  {}",
            crate::cli::chrome::accent_rail(),
            "AUR".bold(),
            name.cyan().bold(),
            version.green()
        )
    } else {
        format!("  |  AUR  {name}  {version}")
    }
}

/// Print AUR build progress phase
pub fn print_aur_build_phase(phase: &str, package: &str) {
    if output_mode() == OutputMode::Quiet {
        return;
    }
    let phase = crate::cli::style::sanitize_terminal_text(phase);
    let package = crate::cli::style::sanitize_terminal_text(package);
    let line = if crate::cli::style::colors_enabled() {
        format!("  {} {} {}", "·".magenta(), phase.dimmed(), package.cyan())
    } else {
        format!("  · {phase} {package}")
    };
    emit_or_defer(line);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use indicatif::{ProgressDrawTarget, ProgressStyle, TermLike};
    use std::io;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug, Default)]
    pub(crate) struct RecordingTerm {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingTerm {
        fn record(&self, event: impl Into<String>) {
            self.events
                .lock()
                .expect("recording terminal lock")
                .push(event.into());
        }

        fn events(&self) -> Vec<String> {
            self.events.lock().expect("recording terminal lock").clone()
        }
    }

    impl RecordingTerm {
        pub(crate) fn writes(&self) -> Vec<String> {
            self.events()
                .iter()
                .filter_map(|event| {
                    event
                        .strip_prefix("write:")
                        .or_else(|| event.strip_prefix("line:"))
                })
                .map(|text| console::strip_ansi_codes(text).into_owned())
                .filter(|text| !text.trim().is_empty())
                .collect()
        }
    }

    static RECORDED_STDOUT: Mutex<Option<RecordingTerm>> = Mutex::new(None);

    pub(super) fn recorded_stdout_terminal() -> Option<RecordingTerm> {
        RECORDED_STDOUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn clear_recorded_stdout_terminal() {
        *RECORDED_STDOUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub(crate) fn recording_completion_terminal() -> RecordingTerm {
        let terminal = RecordingTerm::default();
        progress_registry()
            .set_draw_target(ProgressDrawTarget::term_like(Box::new(terminal.clone())));
        *RECORDED_STDOUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(terminal.clone());
        OUTPUT_MODE.store(OutputMode::Interactive as u8, Ordering::Relaxed);
        terminal
    }

    impl TermLike for RecordingTerm {
        fn width(&self) -> u16 {
            120
        }

        fn move_cursor_up(&self, lines: usize) -> io::Result<()> {
            self.record(format!("up:{lines}"));
            Ok(())
        }

        fn move_cursor_down(&self, lines: usize) -> io::Result<()> {
            self.record(format!("down:{lines}"));
            Ok(())
        }

        fn move_cursor_right(&self, columns: usize) -> io::Result<()> {
            self.record(format!("right:{columns}"));
            Ok(())
        }

        fn move_cursor_left(&self, columns: usize) -> io::Result<()> {
            self.record(format!("left:{columns}"));
            Ok(())
        }

        fn write_line(&self, text: &str) -> io::Result<()> {
            self.record(format!("line:{text}"));
            Ok(())
        }

        fn write_str(&self, text: &str) -> io::Result<()> {
            self.record(format!("write:{text}"));
            Ok(())
        }

        fn clear_line(&self) -> io::Result<()> {
            self.record("clear");
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            self.record("flush");
            Ok(())
        }
    }

    fn recording_spinner(message: &str) -> (ProgressBar, RecordingTerm) {
        configure_output(0, false);
        let terminal = RecordingTerm::default();
        let progress = ProgressBar::with_draw_target(
            None,
            ProgressDrawTarget::term_like(Box::new(terminal.clone())),
        );
        progress.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner} {msg}")
                .expect("static progress template"),
        );
        progress.set_message(message.to_string());
        progress.tick();
        (progress, terminal)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hidden_progress_messages_fixture() {
        if std::env::var_os("OMG_HIDDEN_PROGRESS_MESSAGES_FIXTURE").is_none() {
            return;
        }
        assert!(std::io::stderr().is_terminal());
        configure_output(0, false);

        print_warning("fixture snapshot warning");
        print_error("fixture operation error");
        print_info("fixture operation information");
        let guard = quiesce_terminal();
        #[cfg(feature = "arch")]
        {
            clear_live_progress();
            assert!(progress_registry().is_hidden());
        }
        print_warning("fixture deferred warning");
        println!("fixture prompt released");
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hidden_progress_preserves_messages_in_real_terminals() {
        use std::fs::File;
        use std::io::Read;
        use std::process::{Command, Stdio};

        let launcher = crate::core::privilege::root_controlled_program_path("setsid")
            .expect("trusted terminal fixture launcher");
        let executable = std::env::current_exe().expect("current UI test executable");
        for term in [None, Some("dumb")] {
            let pty = nix::pty::openpty(None, None).expect("private UI fixture terminal");
            for descriptor in [&pty.master, &pty.slave] {
                nix::fcntl::fcntl(
                    descriptor,
                    nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
                )
                .expect("close private terminal descriptors on exec");
            }
            let mut master = File::from(pty.master);
            let slave = File::from(pty.slave);
            let mut command = Command::new(&launcher);
            command
                .args(["--ctty", "--"])
                .arg(&executable)
                .args([
                    "--exact",
                    "cli::modern_ui::tests::hidden_progress_messages_fixture",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("OMG_HIDDEN_PROGRESS_MESSAGES_FIXTURE", "1")
                .env_remove("TERM")
                .stdin(Stdio::from(slave.try_clone().expect("fixture stdin")))
                .stdout(Stdio::from(slave.try_clone().expect("fixture stdout")))
                .stderr(Stdio::from(slave));
            if let Some(term) = term {
                command.env("TERM", term);
            }
            let status = command.status().expect("run isolated terminal UI fixture");
            drop(command);
            let mut captured = Vec::new();
            let terminal_closed = master
                .read_to_end(&mut captured)
                .expect_err("a closed Linux PTY reports EIO after its output is drained");
            assert_eq!(terminal_closed.raw_os_error(), Some(nix::libc::EIO));
            let captured = String::from_utf8(captured).expect("UTF-8 terminal UI messages");
            assert!(status.success(), "TERM={term:?}: {captured}");
            for message in [
                "fixture snapshot warning",
                "fixture operation error",
                "fixture operation information",
                "fixture deferred warning",
            ] {
                assert_eq!(
                    captured.matches(message).count(),
                    1,
                    "TERM={term:?} must display each message once: {captured}"
                );
            }
            assert!(
                captured
                    .find("fixture prompt released")
                    .expect("prompt marker")
                    < captured
                        .find("fixture deferred warning")
                        .expect("deferred warning"),
                "quiesced warning must wait until the prompt releases the terminal: {captured}"
            );
        }
    }

    #[test]
    fn hiding_progress_clears_existing_rows_before_a_prompt() {
        let terminal = RecordingTerm::default();
        let progress = MultiProgress::with_draw_target(ProgressDrawTarget::term_like(Box::new(
            terminal.clone(),
        )));
        let spinner = progress.add(ProgressBar::new_spinner());
        spinner.set_message("active build");
        spinner.tick();
        let event_count = terminal.events().len();

        hide_progress(&progress);

        assert!(
            terminal.events()[event_count..]
                .iter()
                .any(|event| event == "clear"),
            "an existing progress row must be erased before prompt rendering"
        );
    }

    #[test]
    #[serial_test::serial]
    fn register_spinner_detaches_the_incoming_draw_target() {
        OUTPUT_MODE.store(OutputMode::Interactive as u8, Ordering::Relaxed);
        let terminal = RecordingTerm::default();
        let bar = ProgressBar::with_draw_target(
            None,
            ProgressDrawTarget::term_like(Box::new(terminal.clone())),
        );
        bar.set_message("Syncing package databases");
        bar.tick();
        assert!(
            !terminal.events().is_empty(),
            "fixture bar must draw before registration"
        );
        let registered = register_spinner(bar);
        let after_register = terminal.events().len();
        registered.tick();
        registered.finish_and_clear();
        OUTPUT_MODE.store(OutputMode::Plain as u8, Ordering::Relaxed);
        assert_eq!(
            terminal.events().len(),
            after_register,
            "ticks after registration must not keep drawing on the orphan target"
        );
    }

    #[test]
    #[serial_test::serial]
    fn finished_spinner_clears_its_animated_lane() {
        if crate::core::testing::run_isolated_test(
            "cli::modern_ui::tests::finished_spinner_clears_its_animated_lane",
        ) {
            return;
        }
        let (progress, terminal) = recording_spinner("Checking package sources");
        let completion = recording_completion_terminal();

        finish_success(&progress, "Checked", "package sources");
        assert!(progress.is_finished());
        assert_eq!(completion.writes(), ["✓ Checked package sources"]);

        let events = terminal.events();
        assert!(
            !events
                .iter()
                .any(|event| event.contains("Checked package sources")),
            "completed status must be durable output, not a retained animation lane: {events:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn finished_info_spinner_clears_its_animated_lane() {
        if crate::core::testing::run_isolated_test(
            "cli::modern_ui::tests::finished_info_spinner_clears_its_animated_lane",
        ) {
            return;
        }
        let (progress, terminal) = recording_spinner("Checking official repositories");
        let completion = recording_completion_terminal();

        finish_info(&progress, "No updates in official repositories");
        assert!(progress.is_finished());
        assert_eq!(
            completion.writes(),
            ["· No updates in official repositories"]
        );

        let events = terminal.events();
        assert!(
            !events.iter().any(|event| event.contains("No updates")),
            "completed status must be durable output, not a retained animation lane: {events:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn quiet_spinners_are_hidden() {
        configure_output(0, true);
        assert_eq!(output_mode(), OutputMode::Quiet);
        let progress = modern_spinner("phase", "action");
        assert!(progress.is_hidden());
        configure_output(0, false);
    }

    #[test]
    fn output_policy_prioritizes_quiet_and_verbose() {
        assert_eq!(output_mode_for(0, true, true), OutputMode::Quiet);
        assert_eq!(output_mode_for(1, false, true), OutputMode::Verbose);
        assert_eq!(output_mode_for(0, false, true), OutputMode::Interactive);
        assert_eq!(output_mode_for(0, false, false), OutputMode::Plain);
    }

    #[test]
    fn elapsed_time_stays_compact() {
        assert_eq!(format_duration(Duration::from_secs(9)), "9s");
        assert_eq!(format_duration(Duration::from_secs(125)), "2m 05s");
        assert_eq!(format_duration(Duration::from_secs(3_725)), "1h 02m 05s");
    }

    #[test]
    #[serial_test::serial]
    fn phase_header_uses_a_bar_instead_of_emoji() {
        let raw = phase_header_text("Install", "3 packages");
        let text = console::strip_ansi_codes(&raw);
        assert!(!text.contains('📦'));
        assert!(text.contains("Install"));
        assert!(text.contains("3 packages"));
        assert!(text.contains('|') || text.contains('│') || text.contains('┃'));
    }

    #[test]
    #[serial_test::serial]
    fn update_check_header_still_says_checking_for_updates() {
        let raw = phase_header_text("Update", "Checking for updates");
        let text = console::strip_ansi_codes(&raw);
        assert!(text.contains("Checking for updates"));
    }

    #[test]
    #[serial_test::serial]
    fn aur_package_info_is_one_line() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let line = aur_package_info_line("foo\x1b]0;pwn", "1.0-1");
            assert_eq!(line, "  |  AUR  foo]0;pwn  1.0-1");
            assert!(!line.contains('\n'));
            assert!(!line.contains("User-submitted"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn deferred_warnings_and_errors_tag_stderr_and_sanitize_controls() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            configure_output(0, false);
            let guard = quiesce_terminal();
            print_info("ok\x1b[31m");
            print_warning("warn\u{202e}\x07");
            print_error("err\x1b]0;pwn\x07");
            {
                let state = lock_quiesce_state();
                assert_eq!(state.deferred.len(), 3);
                assert_eq!(state.deferred[0].stream, OutputStream::Stdout);
                assert!(state.deferred[0].line.contains("ok[31m"));
                assert!(!state.deferred[0].line.contains('\u{1b}'));
                assert_eq!(state.deferred[1].stream, OutputStream::Stderr);
                assert!(!state.deferred[1].line.contains('\u{202e}'));
                assert!(!state.deferred[1].line.contains('\u{07}'));
                assert_eq!(state.deferred[2].stream, OutputStream::Stderr);
                assert!(!state.deferred[2].line.contains('\u{1b}'));
                assert!(!state.deferred[2].line.contains('\u{07}'));
            }
            drop(guard);
        });
    }

    #[test]
    #[serial_test::serial]
    fn nested_quiesce_defers_success_and_covers_verbose_quiet_and_colored_summary() {
        temp_env::with_vars([("CLICOLOR_FORCE", Some("1")), ("NO_COLOR", None)], || {
            configure_output(0, false);
            let outer = quiesce_terminal();
            let inner = quiesce_terminal();
            print_success("deferred ok");
            drop(inner);
            {
                let state = lock_quiesce_state();
                assert_eq!(state.count, 1);
                assert_eq!(state.deferred.len(), 1);
            }
            drop(outer);

            configure_output(1, false);
            let _aur = aur_build_progress("demo-pkg", std::path::Path::new("/tmp/demo-pkg.log"));
            let updates = vec![
                crate::package_managers::types::UpdateInfo {
                    name: "yay-bin".to_string(),
                    architecture: None,
                    old_version: "1.0-1".to_string(),
                    new_version: "2.0-1".to_string(),
                    repo: "aur".to_string(),
                },
                crate::package_managers::types::UpdateInfo {
                    name: "ripgrep".to_string(),
                    architecture: None,
                    old_version: "14.0-1".to_string(),
                    new_version: "14.1-1".to_string(),
                    repo: "extra".to_string(),
                },
            ];
            print_update_summary(&updates);

            configure_output(0, true);
            print_up_to_date();
            configure_output(0, false);
        });
    }

    #[test]
    #[serial_test::serial]
    fn print_helpers_respect_quiesce_and_sanitize_controls() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            OUTPUT_MODE.store(OutputMode::Plain as u8, Ordering::Relaxed);
            let pb = modern_spinner("Sync\x1b[31m", "repos\u{202e}");
            assert_eq!(pb.message(), "Sync[31m repos");
            pb.finish_and_clear();

            let guard = quiesce_terminal();
            print_section("Section\x1b]0;pwn\x07");
            print_finished_step("Step\x1b[31m", "done\u{202e}");
            print_source_lane("aur\x1b[31m", 1, Duration::from_secs(1));
            print_success_with_packages("Installed", &["pkg\x1b[31m".to_string()]);
            print_up_to_date();
            print_aur_build_phase("Building\x1b[31m", "yay\u{202e}");
            let _aur = aur_build_progress("demo", std::path::Path::new("/tmp/demo.log"));

            let deferred = deferred_snapshot_for_test();
            assert_eq!(
                deferred.len(),
                7,
                "all print helpers must defer while quiesced"
            );
            for (stream, line) in &deferred {
                assert_eq!(*stream, OutputStream::Stdout);
                assert!(!line.contains('\u{1b}'), "{line:?}");
                assert!(!line.contains('\u{202e}'), "{line:?}");
            }
            assert!(deferred[0].1.contains("Section]0;pwn"));
            assert!(deferred[1].1.contains("Step[31m done"));
            assert!(deferred[2].1.contains("aur[31m"));
            assert!(deferred[3].1.contains("pkg[31m"));
            assert!(deferred[4].1.contains("System is up to date"));
            assert!(deferred[5].1.contains("Building[31m yay"));
            assert!(deferred[6].1.contains("Building demo from AUR"));
            drop(guard);

            assert!(deferred_snapshot_for_test().is_empty());
        });
    }

    #[test]
    #[serial_test::serial]
    fn print_helpers_cover_colored_and_truncated_summary_branches() {
        let packages: Vec<String> = (0..12).map(|i| format!("pkg-{i}")).collect();
        let updates: Vec<crate::package_managers::types::UpdateInfo> = (0..17)
            .map(|i| crate::package_managers::types::UpdateInfo {
                name: format!("pkg-{i}"),
                architecture: None,
                old_version: "1.0-1".to_string(),
                new_version: "2.0-1".to_string(),
                repo: if i == 0 {
                    "aur".to_string()
                } else {
                    "extra".to_string()
                },
            })
            .collect();

        temp_env::with_vars(
            [
                ("NO_COLOR", Some("1")),
                ("CLICOLOR_FORCE", None),
                ("OMG_COLORS", None),
            ],
            || {
                configure_output(0, false);
                let guard = quiesce_terminal();
                print_success_with_packages("Installed", &packages);
                print_update_summary(&updates);
                let deferred = deferred_snapshot_for_test();
                assert_eq!(deferred.len(), 2);
                assert!(deferred[0].1.contains("2 more packages"));
                assert!(deferred[1].1.contains("and 2 more"));
                drop(guard);
            },
        );

        temp_env::with_vars(
            [
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", Some("1")),
                ("OMG_COLORS", Some("always")),
            ],
            || {
                configure_output(0, false);
                let guard = quiesce_terminal();
                print_section("Colored Section");
                print_success_with_packages("Installed", &packages);
                print_update_summary(&updates);
                print_up_to_date();
                print_aur_build_phase("Building", "yay");
                let deferred = deferred_snapshot_for_test();
                assert_eq!(deferred.len(), 5);
                assert!(console::strip_ansi_codes(&deferred[0].1).contains("Colored Section"));
                assert!(console::strip_ansi_codes(&deferred[1].1).contains("2 more packages"));
                assert!(console::strip_ansi_codes(&deferred[2].1).contains("and 2 more"));
                assert!(console::strip_ansi_codes(&deferred[3].1).contains("System is up to date"));
                assert!(console::strip_ansi_codes(&deferred[4].1).contains("Building yay"));
                drop(guard);
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn emit_or_defer_to_does_not_misroute_stdout_to_stderr_progress_target() {
        configure_output(0, false);
        let stderr_target = RecordingTerm::default();
        progress_registry().set_draw_target(ProgressDrawTarget::term_like(Box::new(
            stderr_target.clone(),
        )));
        OUTPUT_MODE.store(OutputMode::Interactive as u8, Ordering::Relaxed);
        let _restore = scopeguard::guard((), |()| {
            progress_registry().set_draw_target(ProgressDrawTarget::hidden());
            configure_output(0, false);
        });

        let bar = register_spinner(ProgressBar::new_spinner());
        bar.set_message("live stderr bar");
        bar.tick();

        emit_or_defer_to(
            OutputStream::Stdout,
            "stdout-must-not-hit-stderr-target".to_string(),
        );
        emit_or_defer_to(OutputStream::Stderr, "stderr-line".to_string());
        bar.finish_and_clear();

        assert!(
            !stderr_target
                .writes()
                .iter()
                .any(|line| line.contains("stdout-must-not-hit-stderr-target")),
            "stdout lines must never be routed through MultiProgress::println onto stderr: {:?}",
            stderr_target.writes()
        );
        assert!(
            stderr_target.events().iter().any(|event| event == "clear"),
            "interactive output must suspend live progress before writing: {:?}",
            stderr_target.events()
        );
    }

    #[test]
    #[serial_test::serial]
    fn modern_spinner_respects_unicode_setting_and_skips_steady_tick_when_hidden() {
        let _restore = scopeguard::guard((), |()| {
            progress_registry().set_draw_target(ProgressDrawTarget::hidden());
            configure_output(0, false);
        });

        temp_env::with_vars(
            [
                ("NO_COLOR", Some("1")),
                ("OMG_COLORS", None::<&str>),
                ("OMG_UNICODE", Some("0")),
            ],
            || {
                OUTPUT_MODE.store(OutputMode::Plain as u8, Ordering::Relaxed);
                let hidden = modern_spinner("Sync", "repos");
                assert!(hidden.is_hidden());
                assert_eq!(hidden.message(), "Sync repos");
                hidden.finish_and_clear();
            },
        );

        temp_env::with_vars(
            [
                ("NO_COLOR", None::<&str>),
                ("OMG_COLORS", Some("never")),
                ("OMG_UNICODE", Some("0")),
            ],
            || {
                let ascii_term = RecordingTerm::default();
                progress_registry()
                    .set_draw_target(ProgressDrawTarget::term_like(Box::new(ascii_term.clone())));
                OUTPUT_MODE.store(OutputMode::Interactive as u8, Ordering::Relaxed);

                let pb = modern_spinner("Sync", "repos");
                assert!(!pb.is_hidden());
                pb.tick();
                pb.finish_and_clear();

                let rendered = ascii_term.writes().join("\n");
                assert!(rendered.contains("Sync repos"), "{rendered:?}");
                assert!(
                    rendered.chars().any(|c| "-\\|/".contains(c)),
                    "expected ASCII spinner frame when OMG_UNICODE=0: {rendered:?}"
                );
                assert!(
                    !rendered.chars().any(|c| "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(c)),
                    "unexpected Braille frame when OMG_UNICODE=0: {rendered:?}"
                );
            },
        );

        temp_env::with_vars(
            [
                ("NO_COLOR", None::<&str>),
                ("OMG_COLORS", Some("always")),
                ("OMG_UNICODE", Some("1")),
            ],
            || {
                let unicode_term = RecordingTerm::default();
                progress_registry().set_draw_target(ProgressDrawTarget::term_like(Box::new(
                    unicode_term.clone(),
                )));
                OUTPUT_MODE.store(OutputMode::Interactive as u8, Ordering::Relaxed);

                let pb = modern_spinner("Sync", "repos");
                assert!(!pb.is_hidden());
                pb.tick();
                pb.finish_and_clear();

                let guard = quiesce_terminal();
                let quiesced = modern_spinner("Sync", "repos");
                assert!(quiesced.is_hidden());
                quiesced.finish_and_clear();
                drop(guard);

                let rendered = unicode_term.writes().join("\n");
                assert!(rendered.contains("Sync repos"), "{rendered:?}");
                assert!(
                    rendered.chars().any(|c| "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".contains(c)),
                    "expected Unicode spinner frame when OMG_UNICODE=1: {rendered:?}"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn stderr_warnings_and_errors_honor_stderr_color_setting() {
        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("always"))],
            || {
                configure_output(0, false);
                let guard = quiesce_terminal();
                print_error("boom");
                print_warning("heads up");
                let deferred = deferred_snapshot_for_test();
                assert_eq!(deferred.len(), 2);
                assert_eq!(deferred[0].0, OutputStream::Stderr);
                assert!(deferred[0].1.contains('\u{1b}'), "{:?}", deferred[0].1);
                assert!(console::strip_ansi_codes(&deferred[0].1).contains("✗ boom"));
                assert_eq!(deferred[1].0, OutputStream::Stderr);
                assert!(deferred[1].1.contains('\u{1b}'), "{:?}", deferred[1].1);
                assert!(console::strip_ansi_codes(&deferred[1].1).contains("! heads up"));
                drop(guard);
            },
        );

        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("never"))],
            || {
                configure_output(0, false);
                let guard = quiesce_terminal();
                print_error("boom");
                print_warning("heads up");
                let deferred = deferred_snapshot_for_test();
                assert_eq!(deferred.len(), 2);
                for (stream, line) in &deferred {
                    assert_eq!(*stream, OutputStream::Stderr);
                    assert!(!line.contains('\u{1b}'), "{line:?}");
                }
                assert!(deferred[0].1.contains("✗ boom"));
                assert!(deferred[1].1.contains("! heads up"));
                drop(guard);
            },
        );
    }
}
