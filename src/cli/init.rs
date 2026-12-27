//! Interactive first-run setup wizard for OMG.
//!
//! Reduces friction from install → first successful command to <2 minutes.

use anyhow::{Context, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// RAII guard restoring terminal state even when a menu exits via `?` or an
/// early error; without it a failed `event::read()` leaves the tty in raw mode.
struct RawModeGuard;

impl RawModeGuard {
    fn enable() -> Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Write a single menu option line in raw mode.
///
/// In raw mode, `\n` only moves the cursor down — it does NOT carriage-return
/// to column 0. macOS Terminal.app strictly follows this, causing menu options
/// to scatter across the screen. This helper uses `\r\n` and clears each line
/// before writing to ensure correct cross-platform rendering.
fn write_menu_line(stdout: &mut impl io::Write, text: &str, highlighted: bool) -> Result<()> {
    execute!(
        stdout,
        cursor::MoveToColumn(0),
        terminal::Clear(ClearType::CurrentLine)
    )?;
    if highlighted {
        write_styled(stdout, Color::Green, text)?;
        execute!(stdout, Print("\r\n"))?;
    } else {
        execute!(stdout, Print(text), Print("\r\n"))?;
    }
    Ok(())
}

use crate::config::Settings;
use crate::core::sysinfo::{BuildRecommendation, SystemInfo};

#[cfg(test)]
thread_local! {
    static TEST_INTERACTIVE_TERMINAL: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
    static TEST_MENU_CHOICES: std::cell::RefCell<std::collections::VecDeque<usize>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(test)]
fn take_test_menu_choice(option_count: usize) -> Option<usize> {
    TEST_MENU_CHOICES.with(|choices| {
        choices
            .borrow_mut()
            .pop_front()
            .map(|choice| choice.min(option_count - 1))
    })
}

fn interactive_terminal_available() -> bool {
    #[cfg(test)]
    if let Some(forced) = TEST_INTERACTIVE_TERMINAL.with(std::cell::Cell::get) {
        return forced;
    }
    std::io::stdout().is_terminal() && std::io::stdin().is_terminal()
}

fn is_menu_cancel_key(key: &KeyEvent) -> bool {
    key.code == KeyCode::Char('q')
        || (key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'd')))
}

/// Core interactive single-select menu loop shared by all wizard prompts.
///
/// Renders each option via `render` (highlighting the active row), then
/// handles ↑/↓ navigation, Enter to confirm, and q, Ctrl+C, or Ctrl+D to cancel. Raw mode is
/// enabled here and restored on every exit path via [`RawModeGuard`].
///
/// Non-press key events fall through to the `MoveUp` redraw instead of
/// `continue`-ing past it: skipping the move desynchronises the cursor and
/// makes the next redraw paint below the menu (observed on terminals that
/// emit release/repeat events).
fn run_menu<T: Copy>(
    stdout: &mut io::Stdout,
    options: &[T],
    initial: usize,
    render: impl Fn(&T) -> String,
) -> Result<T> {
    assert!(!options.is_empty(), "menu needs at least one option");
    #[cfg(test)]
    if let Some(choice) = take_test_menu_choice(options.len()) {
        for opt in options {
            let _ = render(opt);
        }
        return Ok(options[choice]);
    }
    let _raw = RawModeGuard::enable()?;
    let mut selected = initial.min(options.len() - 1);

    loop {
        for (i, opt) in options.iter().enumerate() {
            let label = render(opt);
            let text = if i == selected {
                format!("  ▸ {label}")
            } else {
                format!("    {label}")
            };
            write_menu_line(stdout, &text, i == selected)?;
        }

        stdout.flush()?;

        if let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            if is_menu_cancel_key(&key) {
                anyhow::bail!("Setup cancelled");
            }
            match key.code {
                KeyCode::Up => selected = selected.saturating_sub(1),
                KeyCode::Down => selected = (selected + 1).min(options.len() - 1),
                KeyCode::Enter => return Ok(options[selected]),
                _ => {}
            }
        }

        // Move cursor back up to redraw.
        execute!(stdout, cursor::MoveUp(options.len() as u16))?;
    }
}

/// Shell options for hook installation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Zsh,
    Bash,
    Fish,
}

impl Shell {
    fn name(self) -> &'static str {
        match self {
            Shell::Zsh => "zsh",
            Shell::Bash => "bash",
            Shell::Fish => "fish",
        }
    }

    fn config_file(self) -> &'static str {
        match self {
            Shell::Zsh => "~/.zshrc",
            Shell::Bash => "~/.bashrc",
            Shell::Fish => "~/.config/fish/config.fish",
        }
    }

    fn hook_command(self) -> String {
        match self {
            Shell::Zsh => r#"eval "$(omg hook zsh)""#.to_string(),
            Shell::Bash => r#"eval "$(omg hook bash)""#.to_string(),
            Shell::Fish => "omg hook fish | source".to_string(),
        }
    }
}

/// Daemon startup options
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStartup {
    /// Start daemon on shell init (fastest, recommended)
    OnShellInit,
    /// Start daemon on first OMG command
    OnDemand,
    /// Use systemd user service
    Systemd,
    /// Don't auto-start daemon
    Manual,
}

fn effective_daemon_startup(selected: DaemonStartup, daemon_disabled: bool) -> DaemonStartup {
    if daemon_disabled {
        DaemonStartup::Manual
    } else {
        selected
    }
}

impl DaemonStartup {
    fn name(self) -> &'static str {
        match self {
            DaemonStartup::OnShellInit => "On shell init (fastest)",
            DaemonStartup::OnDemand => "On first OMG command",
            DaemonStartup::Systemd => "Systemd user service",
            DaemonStartup::Manual => "Manual (I'll start it myself)",
        }
    }
}

/// Wizard state
struct WizardState {
    shell: Option<Shell>,
    daemon_startup: DaemonStartup,
    telemetry_enabled: bool,
    build_config: Option<BuildRecommendation>,
    capture_env: bool,
}

impl Default for WizardState {
    fn default() -> Self {
        Self {
            shell: None,
            daemon_startup: DaemonStartup::OnShellInit,
            telemetry_enabled: false,
            build_config: None,
            capture_env: true,
        }
    }
}

/// Run the interactive setup wizard
pub async fn run_interactive(skip_shell: bool, skip_daemon: bool) -> Result<()> {
    // Check if we are in a non-interactive terminal (e.g. CI)
    if !interactive_terminal_available() {
        println!("Non-interactive terminal detected, running with defaults...");
        return run_defaults(skip_shell, skip_daemon).await;
    }

    let mut stdout = io::stdout();

    // Clear screen and show welcome
    execute!(
        stdout,
        terminal::Clear(ClearType::All),
        cursor::MoveTo(0, 0)
    )?;

    print_header(&mut stdout)?;
    println!();

    let mut state = WizardState::default();

    if !skip_shell {
        state.shell = Some(select_shell(&mut stdout)?);
        println!();
    }

    if !skip_daemon {
        state.daemon_startup = effective_daemon_startup(
            select_daemon_startup(&mut stdout)?,
            crate::core::client::DaemonClient::daemon_disabled(),
        );
        println!();
    }

    state.telemetry_enabled = select_telemetry_consent(&mut stdout)?;
    println!();

    state.build_config = select_build_config(&mut stdout)?;
    println!();

    state.capture_env = confirm_env_capture(&mut stdout)?;
    println!();

    // Apply configuration
    println!();
    write_styled(
        &mut stdout,
        Color::Cyan,
        "═══════════════════════════════════════════════════════════\n  Applying Configuration\n═══════════════════════════════════════════════════════════\n",
    )?;
    println!();

    // Install shell hook (with daemon startup if user selected OnShellInit)
    if let Some(shell) = state.shell {
        let start_daemon_on_shell = state.daemon_startup == DaemonStartup::OnShellInit;
        install_shell_hook(&mut stdout, shell, start_daemon_on_shell)?;
    }

    // Configure daemon startup
    configure_daemon_startup(&mut stdout, state.daemon_startup).await?;

    // Configure telemetry
    apply_telemetry_config(&mut stdout, state.telemetry_enabled)?;

    // Apply build configuration
    if let Some(ref config) = state.build_config {
        apply_build_config(&mut stdout, config)?;
    }

    // Capture environment
    if state.capture_env {
        capture_environment(&mut stdout).await?;
    }

    // Show completion message
    print_completion(&mut stdout, &state)?;

    Ok(())
}

fn select_telemetry_consent(stdout: &mut io::Stdout) -> Result<bool> {
    write_styled(stdout, Color::Cyan, "Step 3/5: ")?;
    writeln!(stdout, "Telemetry & Anonymous Data")?;
    write_styled(
        stdout,
        Color::DarkGrey,
        "  OMG collects anonymous data to help improve the tool.\n  We collect: OMG version, OS/Arch, and a random install ID.\n  We NEVER collect: personal info, filenames, or command args.\n",
    )?;
    println!();

    select_binary_menu(
        stdout,
        "Yes, I'd like to help improve OMG (anonymous)",
        "No, keep everything local",
    )
}

fn apply_telemetry_config(stdout: &mut io::Stdout, enabled: bool) -> Result<()> {
    write!(stdout, "  ")?;
    write_styled(stdout, Color::Blue, "→")?;
    write!(stdout, " Configuring telemetry...")?;

    let _write_lock = Settings::write_lock()?;
    let mut settings = Settings::load().context("Failed to load OMG settings")?;
    settings.telemetry_enabled = enabled;

    settings
        .save()
        .context("Failed to persist telemetry configuration")?;
    if !enabled {
        crate::core::telemetry::purge_persisted_queue()
            .context("Failed to purge queued telemetry after disabling telemetry")?;
    }
    let status = if enabled { "enabled" } else { "disabled" };
    write_styled(stdout, Color::Green, &format!(" ✓ ({status})\n"))?;

    Ok(())
}

fn write_styled(stdout: &mut impl io::Write, color: Color, text: &str) -> Result<()> {
    if crate::cli::style::colors_enabled() {
        execute!(stdout, SetForegroundColor(color), Print(text), ResetColor)?;
    } else {
        write!(stdout, "{text}")?;
    }
    Ok(())
}

/// Run with defaults (non-interactive).
pub async fn run_defaults(skip_shell: bool, skip_daemon: bool) -> Result<()> {
    let mut stdout = io::stdout();

    println!();
    write_styled(&mut stdout, Color::Cyan, "OMG")?;
    println!(" Setting up with defaults...\n");

    let shell = if skip_shell {
        println!("  → Shell hook: skipped");
        None
    } else {
        let shell = detect_current_shell();
        if let Some(shell) = shell {
            install_shell_hook(&mut stdout, shell, false)?;
        }
        shell
    };

    if skip_daemon {
        println!("  → Daemon setup: skipped");
    } else {
        let daemon_disabled = crate::core::client::DaemonClient::daemon_disabled();
        configure_daemon_startup(
            &mut stdout,
            if daemon_disabled {
                DaemonStartup::Manual
            } else {
                DaemonStartup::OnDemand
            },
        )
        .await?;
    }

    capture_environment(&mut stdout).await?;

    println!();
    write_styled(&mut stdout, Color::Green, "✓")?;
    println!(" Setup complete!");
    if let Some(shell) = shell {
        println!("  Restart your shell to activate the hook.");
        println!("  Config updated: {}", shell.config_file());
    }

    Ok(())
}

fn print_header(stdout: &mut io::Stdout) -> Result<()> {
    const TOP: &str = "╔═══════════════════════════════════════════════════════════╗\n║";
    const TITLE: &str = "              🚀 Welcome to OMG Setup                      ";
    const SUBTITLE: &str = "    The Fastest Unified Package Manager for Linux          ";
    const BOTTOM: &str = "║\n╚═══════════════════════════════════════════════════════════╝\n";
    write_styled(stdout, Color::Magenta, TOP)?;
    write_styled(stdout, Color::White, TITLE)?;
    write_styled(stdout, Color::Magenta, "║\n║")?;
    write_styled(stdout, Color::DarkGrey, SUBTITLE)?;
    write_styled(stdout, Color::Magenta, BOTTOM)?;
    println!();
    println!("  This wizard will configure OMG in about 60 seconds.");
    println!("  Use ↑/↓ to navigate, Enter to select, q to quit.");
    Ok(())
}

fn detect_current_shell() -> Option<Shell> {
    // Method 1: Check $SHELL environment variable (user's default shell)
    if let Ok(shell) = std::env::var("SHELL")
        && let Some(s) = parse_shell_path(&shell)
    {
        return Some(s);
    }

    // Method 2: Check parent process (actual running shell)
    #[cfg(unix)]
    if let Some(s) = detect_shell_from_parent_process() {
        return Some(s);
    }

    // Method 3: Check /etc/passwd for user's configured shell
    #[cfg(unix)]
    if let Ok(user) = std::env::var("USER")
        && let Ok(passwd) = std::fs::read_to_string("/etc/passwd")
    {
        for line in passwd.lines() {
            if line.starts_with(&format!("{user}:"))
                && let Some(shell_path) = line.split(':').next_back()
                && let Some(s) = parse_shell_path(shell_path)
            {
                return Some(s);
            }
        }
    }

    None
}

/// Parse a shell path and return the Shell enum
fn parse_shell_path(path: &str) -> Option<Shell> {
    let shell_name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path);

    match shell_name {
        "zsh" => Some(Shell::Zsh),
        "bash" => Some(Shell::Bash),
        "fish" => Some(Shell::Fish),
        _ => None,
    }
}

/// Detect shell from the parent process (the actual running shell, not the
/// login default).
#[cfg(unix)]
fn detect_shell_from_parent_process() -> Option<Shell> {
    use std::fs;

    // Get the PARENT process id; std::process::id() would read our own
    // /proc entry, which is always "omg" and can never match a shell.
    let ppid = rustix::process::getppid()?;
    let ppid = rustix::process::Pid::as_raw(Some(ppid));

    // Try to read /proc/{ppid}/comm or /proc/{ppid}/cmdline
    if let Ok(comm) = fs::read_to_string(format!("/proc/{ppid}/comm"))
        && let Some(s) = parse_shell_path(comm.trim())
    {
        return Some(s);
    }

    // Fallback: check cmdline
    if let Ok(cmdline) = fs::read_to_string(format!("/proc/{ppid}/cmdline"))
        && let Some(s) = parse_shell_path(cmdline.split('\0').next().unwrap_or(""))
    {
        return Some(s);
    }

    None
}

fn select_shell(stdout: &mut io::Stdout) -> Result<Shell> {
    let detected = detect_current_shell();
    let shells = [Shell::Zsh, Shell::Bash, Shell::Fish];
    let initial = detected.map_or(0, |d| shells.iter().position(|&s| s == d).unwrap_or(0));

    write_styled(stdout, Color::Cyan, "Step 1/5: ")?;
    writeln!(stdout, "Select your shell")?;

    if let Some(d) = detected {
        write_styled(
            stdout,
            Color::DarkGrey,
            &format!("  (detected: {})\n", d.name()),
        )?;
    }
    println!();

    run_menu(stdout, &shells, initial, |shell| {
        if Some(*shell) == detected {
            format!("{} (detected)", shell.name())
        } else {
            shell.name().to_owned()
        }
    })
}

fn select_daemon_startup(stdout: &mut io::Stdout) -> Result<DaemonStartup> {
    let options = [
        DaemonStartup::OnShellInit,
        DaemonStartup::OnDemand,
        DaemonStartup::Systemd,
        DaemonStartup::Manual,
    ];

    write_styled(stdout, Color::Cyan, "Step 2/5: ")?;
    writeln!(stdout, "When should the daemon start?")?;
    write_styled(
        stdout,
        Color::DarkGrey,
        "  (daemon enables 22x faster searches via in-memory index)\n",
    )?;
    println!();

    run_menu(stdout, &options, 0, |opt| opt.name().to_owned())
}

fn select_build_config(stdout: &mut io::Stdout) -> Result<Option<BuildRecommendation>> {
    select_build_config_with(
        stdout,
        crate::core::env::distro::detect_distro(),
        SystemInfo::detect,
    )
}

fn select_build_config_with(
    stdout: &mut io::Stdout,
    distro: crate::core::env::distro::Distro,
    detect: impl FnOnce() -> Result<SystemInfo>,
) -> Result<Option<BuildRecommendation>> {
    if !supports_aur_build_config(distro) {
        return Ok(None);
    }
    let sysinfo = detect()?;
    let recommendation = sysinfo.recommend();

    write_styled(stdout, Color::Cyan, "Step 4/5: ")?;
    writeln!(stdout, "Build Performance Settings")?;
    write_styled(
        stdout,
        Color::DarkGrey,
        &format!(
            "  (detected: {} cores, {:.0}GB RAM)\n",
            sysinfo.cpu_cores, sysinfo.ram_gb
        ),
    )?;
    println!();

    // Show detected tools
    let tools_status = format!(
        "  Tools: ccache {} | sccache {} | distcc {}\n",
        if sysinfo.ccache_available {
            "✓"
        } else {
            "✗"
        },
        if sysinfo.sccache_available {
            "✓"
        } else {
            "✗"
        },
        if sysinfo.distcc_available {
            "✓"
        } else {
            "✗"
        }
    );
    write_styled(stdout, Color::DarkGrey, &tools_status)?;
    println!();

    // Show recommendations
    println!("  Recommended settings:");
    for explanation in &recommendation.explanation {
        write!(stdout, "    ")?;
        write_styled(stdout, Color::Green, "•")?;
        writeln!(stdout, " {explanation}")?;
    }
    println!();

    // Confirm
    let applies = select_binary_menu(stdout, "Apply recommended settings", "Skip (use defaults)")?;

    Ok(select_build_recommendation(recommendation, applies))
}

fn supports_aur_build_config(distro: crate::core::env::distro::Distro) -> bool {
    distro == crate::core::env::distro::Distro::Arch
}

fn select_build_recommendation(
    recommendation: BuildRecommendation,
    applies: bool,
) -> Option<BuildRecommendation> {
    applies.then_some(recommendation)
}

fn apply_build_config_to_settings(settings: &mut Settings, config: &BuildRecommendation) {
    if !config.makeflags.is_empty() {
        settings.aur.makeflags = Some(config.makeflags.clone());
    }
    settings.aur.enable_ccache = config.enable_ccache;
    settings.aur.enable_sccache = config.enable_sccache;
    // Respect hardened AUR security profile: do not disable secure_makepkg
    // when the active profile requires it.
    let allow_disable_secure_makepkg =
        settings.aur.security_profile != crate::config::AurSecurityProfile::Hardened;
    settings.aur.secure_makepkg = !(config.disable_secure_makepkg && allow_disable_secure_makepkg);
    settings.aur.build_concurrency = config.build_concurrency;
}

fn report_build_settings_save_result(
    stdout: &mut impl io::Write,
    result: Result<()>,
) -> Result<()> {
    if let Err(e) = result {
        write_styled(stdout, Color::Yellow, &format!(" (failed: {e})\n"))?;
        return Err(e).context("Failed to save build settings");
    }
    write_styled(stdout, Color::Green, " ✓\n")?;
    Ok(())
}

fn apply_build_config(stdout: &mut io::Stdout, config: &BuildRecommendation) -> Result<()> {
    let _write_lock = Settings::write_lock()?;
    apply_build_config_with(
        stdout,
        config,
        || Settings::load().context("Failed to load OMG settings"),
        Settings::save,
    )
}

fn apply_build_config_with(
    stdout: &mut impl io::Write,
    config: &BuildRecommendation,
    load: impl FnOnce() -> Result<Settings>,
    save: impl FnOnce(&Settings) -> Result<()>,
) -> Result<()> {
    write!(stdout, "  ")?;
    write_styled(stdout, Color::Blue, "→")?;
    write!(stdout, " Applying build settings...")?;

    let mut settings = load()?;
    apply_build_config_to_settings(&mut settings, config);
    report_build_settings_save_result(stdout, save(&settings))
}

fn confirm_env_capture(stdout: &mut io::Stdout) -> Result<bool> {
    write_styled(stdout, Color::Cyan, "Step 5/5: ")?;
    writeln!(stdout, "Capture initial environment to omg.lock?")?;
    write_styled(
        stdout,
        Color::DarkGrey,
        "  (enables team sync and drift detection)\n",
    )?;
    println!();

    select_binary_menu(
        stdout,
        "Yes, capture my environment",
        "No, I'll do it later",
    )
}

/// Run a two-option raw-mode menu; returns `true` when the first option is
/// chosen.
fn select_binary_menu(
    stdout: &mut io::Stdout,
    first_label: &str,
    second_label: &str,
) -> Result<bool> {
    let labels = [first_label, second_label];
    run_menu(stdout, &[true, false], 0, |chosen| {
        labels[usize::from(!chosen)].to_owned()
    })
}

const MAX_SHELL_RC_BYTES: u64 = 1024 * 1024;

fn read_optional_shell_rc(path: &Path) -> Result<Option<String>> {
    read_bounded_shell_rc(path, MAX_SHELL_RC_BYTES)
}

fn read_bounded_shell_rc(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to read {}", path.display()));
        }
    };
    if !file
        .metadata()
        .with_context(|| format!("Failed to inspect {}", path.display()))?
        .is_file()
    {
        anyhow::bail!(
            "Shell configuration must be a regular file: {}",
            path.display()
        );
    }
    let mut content = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= max_bytes,
        "Shell configuration exceeds {max_bytes} bytes: {}",
        path.display()
    );
    Ok(Some(content))
}

/// Expand the leading `~` of a shell config path using `$HOME`.
fn resolve_config_path(shell: Shell) -> Result<PathBuf> {
    let home =
        std::env::var_os("HOME").context("Cannot locate your shell config: $HOME is not set")?;
    let relative = shell
        .config_file()
        .strip_prefix("~/")
        .unwrap_or_else(|| shell.config_file());
    Ok(PathBuf::from(home).join(relative))
}

/// Best-effort detection of the user's login shell from `$SHELL`.
pub(crate) fn shell_from_env() -> Option<Shell> {
    parse_shell_path(&std::env::var("SHELL").ok()?)
}

/// Whether shell rc content contains an active (uncommented) `omg hook` invocation.
fn content_has_active_hook(content: &str, shell: Shell) -> bool {
    let invocation = format!("omg hook {}", shell.name());
    content.lines().any(|line| {
        let command = line.split_once('#').map_or(line, |(code, _)| code);
        command.match_indices(&invocation).any(|(index, _)| {
            let before = &command[..index];
            let after = &command[index + invocation.len()..];
            (before.is_empty() || before.ends_with(['(', ' ', '\t', '/', ';', '&']))
                && (after.is_empty() || after.starts_with([')', ' ', '\t', '|', ';']))
        })
    })
}

/// Whether `shell`'s rc file already contains the OMG hook line.
///
/// Used by `omg init` for idempotent installs and by `omg doctor` to verify
/// the hook actually landed on disk.
pub(crate) fn shell_rc_has_hook(shell: Shell) -> bool {
    resolve_config_path(shell)
        .ok()
        .and_then(|path| read_optional_shell_rc(&path).ok())
        .flatten()
        .is_some_and(|content| content_has_active_hook(&content, shell))
}

fn ensure_shell_config_parent(config_path: &Path) -> Result<()> {
    let parent = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("Shell configuration path has no parent directory")?;
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "Failed to create shell config directory {}",
            parent.display()
        )
    })
}

// Let the launcher check this user's socket and ping the daemon. A process-name
// check can match another user's daemon or a process that is not serving IPC.
const DAEMON_SHELL_START: &str = "omg daemon >/dev/null 2>&1 &";

fn install_shell_hook(stdout: &mut io::Stdout, shell: Shell, start_daemon: bool) -> Result<()> {
    let config_path = resolve_config_path(shell)?;
    let hook_cmd = shell.hook_command();

    write!(stdout, "  ")?;
    write_styled(stdout, Color::Blue, "→")?;
    write!(stdout, " Installing {} hook...", shell.name())?;

    if let Some(content) = read_optional_shell_rc(&config_path)?
        && content_has_active_hook(&content, shell)
    {
        writeln!(stdout, " (already installed)")?;
        return Ok(());
    }

    // Append hook to config
    ensure_shell_config_parent(&config_path)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&config_path)
        .with_context(|| format!("Failed to open {}", config_path.display()))?;

    writeln!(file, "\n# OMG shell integration")?;

    // Optionally start daemon on shell init (background, silent)
    if start_daemon {
        writeln!(
            file,
            "# Start OMG daemon if not running (for 22x faster searches)"
        )?;
        writeln!(file, "{DAEMON_SHELL_START}")?;
    }

    writeln!(file, "{hook_cmd}")?;

    write!(stdout, " ")?;
    write_styled(stdout, Color::Green, "✓")?;
    writeln!(stdout)?;

    Ok(())
}

async fn configure_daemon_startup(stdout: &mut io::Stdout, startup: DaemonStartup) -> Result<()> {
    write!(stdout, "  ")?;
    write_styled(stdout, Color::Blue, "→")?;
    write!(stdout, " Configuring daemon...")?;

    match startup {
        DaemonStartup::OnShellInit => {
            write!(stdout, " ")?;
            write_styled(stdout, Color::Green, "✓")?;
            writeln!(stdout, " (via shell hook)")?;
        }
        DaemonStartup::OnDemand => match start_on_demand_daemon().await {
            Ok(()) => {
                write!(stdout, " ")?;
                write_styled(stdout, Color::Green, "✓")?;
                writeln!(stdout, " (started)")?;
            }
            Err(error) => writeln!(stdout, " (not started: {error}; continuing setup)")?,
        },
        DaemonStartup::Systemd => {
            create_systemd_service()?;
            write!(stdout, " ")?;
            write_styled(stdout, Color::Green, "✓")?;
            writeln!(stdout, " (systemd service created)")?;
        }
        DaemonStartup::Manual => {
            writeln!(stdout, " (skipped - run 'omg daemon' when ready)")?;
        }
    }

    Ok(())
}

async fn start_on_demand_daemon() -> Result<()> {
    use std::time::Duration;

    let daemon = omgd_sibling_path().context("matching omgd binary was not found next to omg")?;
    let mut child = Command::new(daemon)
        .arg("--")
        // Detach stdio: the daemon outlives this process, and an inherited
        // pipe would keep the parent's readers open forever.
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("Failed to start the OMG daemon")?;
    // Process creation is not readiness. Bound the entire wait, including
    // connection retries and ping I/O, instead of counting sleeps alone.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            // A healthy existing daemon can answer even if this redundant
            // child exits after losing the singleton lock.
            if let Ok(mut client) = crate::core::client::DaemonClient::connect().await
                && client.ping().await.is_ok()
            {
                return Ok(());
            }
            if let Some(status) = child
                .try_wait()
                .context("Failed to check OMG daemon startup")?
            {
                anyhow::bail!("OMG daemon exited before readiness: {status}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("Timed out waiting for OMG daemon readiness")?
}

/// Resolve the `omgd` binary shipped next to the running `omg`, so a PATH
/// entry shadowing an older install cannot start a version-mismatched daemon
/// (same strategy as `commands::daemon`). Returns `None` when no sibling
/// binary exists.
fn omgd_sibling_path() -> Option<PathBuf> {
    crate::core::paths::sibling_binary("omgd")
}

fn systemd_quote_exec_path(path: &Path) -> String {
    let mut quoted = String::with_capacity(path.as_os_str().len() + 2);
    quoted.push('"');
    for character in path.to_string_lossy().chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' => quoted.push_str("$$"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

/// `omgd` already runs in the foreground (`Type=simple`); the removed
/// `--foreground` flag is rejected by the binary.
fn systemd_exec_start_line(omgd_path: Option<&Path>) -> String {
    omgd_path.map_or_else(
        || "ExecStart=%h/.local/bin/omgd".to_owned(),
        |path| format!("ExecStart={}", systemd_quote_exec_path(path)),
    )
}

fn write_systemd_unit_safely(service_dir: &Path, service_content: &str) -> Result<()> {
    std::fs::create_dir_all(service_dir)?;
    let dir_meta = std::fs::symlink_metadata(service_dir)?;
    anyhow::ensure!(
        !dir_meta.file_type().is_symlink() && dir_meta.file_type().is_dir(),
        "Refusing symlinked systemd unit directory: {}",
        service_dir.display()
    );
    let unit_path = service_dir.join("omgd.service");
    match std::fs::symlink_metadata(&unit_path) {
        Ok(meta) => anyhow::ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "Refusing symlink or non-regular systemd unit file: {}",
            unit_path.display()
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut temp = tempfile::NamedTempFile::new_in(service_dir)?;
    temp.as_file_mut().write_all(service_content.as_bytes())?;
    temp.as_file_mut().sync_all()?;
    temp.persist(&unit_path).map_err(|err| err.error)?;
    Ok(())
}

fn resolve_systemctl_program() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        crate::core::privilege::root_controlled_program_path("systemctl")
            .context("Failed to locate root-controlled systemctl binary")
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from("systemctl"))
    }
}

fn create_systemd_service_with(
    home: &Path,
    resolve_systemctl: impl FnOnce() -> Result<PathBuf>,
) -> Result<()> {
    let service_dir = home.join(".config/systemd/user");

    // Pin ExecStart to the omgd shipped next to this omg; fall back to the
    // historical %h/.local/bin location when it cannot be resolved.
    let exec_start = systemd_exec_start_line(omgd_sibling_path().as_deref());

    let service_content = format!(
        r"[Unit]
Description=OMG Package Manager Daemon
After=default.target

[Service]
Type=simple
{exec_start}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"
    );

    write_systemd_unit_safely(&service_dir, &service_content)?;

    let systemctl = resolve_systemctl()?;

    let reload = Command::new(&systemctl)
        .args(["--user", "daemon-reload", "--"])
        .status()
        .context("Failed to run systemctl --user daemon-reload")?;
    if !reload.success() {
        anyhow::bail!("systemctl --user daemon-reload failed with {reload}");
    }

    let enable = Command::new(&systemctl)
        .args(["--user", "enable", "--now", "--", "omgd.service"])
        .status()
        .context("Failed to enable the omgd systemd user service")?;
    if !enable.success() {
        anyhow::bail!("systemctl --user enable --now omgd.service failed with {enable}");
    }

    Ok(())
}

fn create_systemd_service() -> Result<()> {
    let home = std::env::var("HOME")?;
    create_systemd_service_with(Path::new(&home), resolve_systemctl_program)
}

async fn capture_environment(stdout: &mut io::Stdout) -> Result<()> {
    write!(stdout, "  ")?;
    write_styled(stdout, Color::Blue, "→")?;
    write!(stdout, " Capturing environment...")?;
    stdout.flush()?;

    if std::path::Path::new("omg.lock").exists() {
        write!(stdout, " ")?;
        write_styled(stdout, Color::Green, "✓")?;
        writeln!(stdout, " (preserved existing omg.lock)")?;
        return Ok(());
    }

    report_env_capture_result(
        stdout,
        std::path::Path::new("omg.lock"),
        crate::core::env::fingerprint::EnvironmentState::capture().await,
    )
}

fn report_env_capture_result(
    stdout: &mut io::Stdout,
    lock_path: &std::path::Path,
    result: Result<crate::core::env::fingerprint::EnvironmentState>,
) -> Result<()> {
    match result {
        Ok(state) => {
            state
                .save(lock_path)
                .context("Failed to write environment baseline omg.lock")?;
            write!(stdout, " ")?;
            write_styled(stdout, Color::Green, "✓")?;
            writeln!(stdout)?;
        }
        Err(e) => {
            write!(stdout, " ")?;
            write_styled(stdout, Color::Yellow, "⚠")?;
            writeln!(stdout, " (skipped: {e})")?;
        }
    }
    Ok(())
}

fn print_completion(stdout: &mut io::Stdout, state: &WizardState) -> Result<()> {
    println!();
    write_styled(
        stdout,
        Color::Green,
        "═══════════════════════════════════════════════════════════\n  ✓ Setup Complete!\n═══════════════════════════════════════════════════════════\n",
    )?;
    println!();

    println!(
        "  {} Restart your shell or run:",
        crate::cli::style::emphasis("Next:")
    );
    if let Some(shell) = state.shell {
        println!("      source {}", shell.config_file());
    }
    println!();

    println!(
        "  {} Try these commands:",
        crate::cli::style::emphasis("Quick start:")
    );
    println!("      omg search vim          # 22x faster than pacman");
    println!("      omg use node 20         # Install & switch Node.js");
    println!("      omg status              # System overview");
    println!("      omg dash                # Interactive dashboard");
    println!();

    write_styled(
        stdout,
        Color::DarkGrey,
        "  Full docs: https://github.com/omg-cli/omg/tree/main/docs\n",
    )?;

    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn shell_hook_detection_distinguishes_commands_and_shells() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            assert!(content_has_active_hook(&shell.hook_command(), shell));
        }
        for line in [
            "omg hooks status",
            "omg hook-env",
            "export X=1 # omg hook bash",
            "eval \"$(other-omg hook bash)\"",
            "eval \"$(omg hook bashful)\"",
            &Shell::Zsh.hook_command(),
        ] {
            assert!(!content_has_active_hook(line, Shell::Bash), "{line}");
        }
    }

    #[test]
    fn macos_init_skips_linux_aur_hardware_detection() {
        assert!(!supports_aur_build_config(
            crate::core::env::distro::Distro::MacOS
        ));
    }

    #[test]
    fn arch_init_keeps_aur_build_configuration() {
        assert!(supports_aur_build_config(
            crate::core::env::distro::Distro::Arch
        ));
    }

    #[test]
    fn raw_mode_menu_recognizes_interrupt_keys() {
        for code in [KeyCode::Char('c'), KeyCode::Char('d')] {
            let key = KeyEvent::new(code, KeyModifiers::CONTROL);
            assert!(is_menu_cancel_key(&key));
        }
        assert!(is_menu_cancel_key(&KeyEvent::new(
            KeyCode::Char('q'),
            KeyModifiers::NONE
        )));
        assert!(!is_menu_cancel_key(&KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::NONE
        )));
    }

    #[test]
    fn systemd_exec_paths_are_quoted_and_escape_unit_expansion() {
        let path = Path::new(r#"/opt/OMG $Build%/omg\"daemon"#);
        assert_eq!(
            systemd_quote_exec_path(path),
            r#""/opt/OMG $$Build%%/omg\\\"daemon""#
        );
    }

    #[test]
    fn systemd_exec_start_omits_removed_foreground_flag() {
        assert_eq!(
            systemd_exec_start_line(None),
            "ExecStart=%h/.local/bin/omgd"
        );
        let path = Path::new("/opt/omg/omgd");
        let line = systemd_exec_start_line(Some(path));
        assert_eq!(line, format!("ExecStart={}", systemd_quote_exec_path(path)));
        assert!(!systemd_exec_start_line(None).contains("--foreground"));
        assert!(!line.contains("--foreground"));

        // Symlink-safe systemd unit write succeeds on regular paths and rejects symlink targets.
        let dir = tempfile::tempdir().expect("tempdir");
        let unit_dir = dir.path().join("user");
        write_systemd_unit_safely(&unit_dir, "[Unit]\n").expect("fresh write");
        write_systemd_unit_safely(&unit_dir, "[Unit]\nDescription=updated\n")
            .expect("replace regular unit");
        #[cfg(unix)]
        {
            let target = dir.path().join("outside");
            std::fs::write(&target, "keep").expect("write outside");
            let link_dir = dir.path().join("link-dir");
            std::os::unix::fs::symlink(&unit_dir, &link_dir).expect("symlink dir");
            assert!(write_systemd_unit_safely(&link_dir, "[Unit]\n").is_err());
            let unit_file = unit_dir.join("omgd.service");
            std::fs::remove_file(&unit_file).expect("rm unit");
            std::os::unix::fs::symlink(&target, &unit_file).expect("symlink unit");
            assert!(write_systemd_unit_safely(&unit_dir, "[Unit]\n").is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        }
    }

    #[test]
    fn disabled_daemon_forces_manual_wizard_startup() {
        assert_eq!(
            effective_daemon_startup(DaemonStartup::OnShellInit, true),
            DaemonStartup::Manual
        );
        assert_eq!(
            effective_daemon_startup(DaemonStartup::OnDemand, false),
            DaemonStartup::OnDemand
        );
    }

    #[test]
    fn skipping_build_recommendations_preserves_existing_settings() {
        let recommendation = BuildRecommendation {
            makeflags: "-j8".to_string(),
            enable_ccache: true,
            enable_sccache: false,
            disable_secure_makepkg: false,
            build_concurrency: 8,
            explanation: Vec::new(),
        };

        assert!(select_build_recommendation(recommendation.clone(), false).is_none());
        assert_eq!(
            select_build_recommendation(recommendation, true)
                .expect("apply selection")
                .build_concurrency,
            8
        );
    }

    #[test]
    fn shell_hook_parent_directory_is_created_before_opening_rc_file() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join(".config/fish/config.fish");

        ensure_shell_config_parent(&config_path).unwrap();

        assert!(config_path.parent().unwrap().is_dir());
    }

    #[test]
    fn test_read_optional_shell_rc_missing_is_none() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        assert!(read_optional_shell_rc(&missing).unwrap().is_none());
    }

    #[test]
    fn test_read_optional_shell_rc_reads_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(".zshrc");
        std::fs::write(&path, "eval \"$(omg hook zsh)\"\n").unwrap();
        let content = read_optional_shell_rc(&path).unwrap().unwrap();
        assert!(content.contains("omg hook"));
    }

    #[cfg(unix)]
    #[test]
    fn shell_rc_nonregular_nodes_are_rejected_without_blocking() {
        use std::os::unix::fs::FileTypeExt as _;

        if crate::core::testing::run_isolated_test(
            "cli::init::tests::shell_rc_nonregular_nodes_are_rejected_without_blocking",
        ) {
            return;
        }
        let directory = tempfile::tempdir().expect("private shell home");
        let rc = directory.path().join(".bashrc");
        nix::unistd::mkfifo(&rc, nix::sys::stat::Mode::S_IRWXU).expect("private rc FIFO");
        read_optional_shell_rc(&rc)
            .expect_err("a special shell rc must fail promptly rather than wait for a writer");
        temp_env::with_var("HOME", Some(directory.path().as_os_str()), || {
            assert!(!shell_rc_has_hook(Shell::Bash));
            install_shell_hook(&mut io::stdout(), Shell::Bash, false)
                .expect_err("init must refuse to append to a special shell rc");
        });
        assert!(
            std::fs::symlink_metadata(&rc)
                .expect("original rc remains")
                .file_type()
                .is_fifo(),
            "inspection must preserve the user's special file"
        );
        let target = directory.path().join("linked-rc-fifo");
        std::fs::rename(&rc, &target).expect("retain FIFO for symlink control");
        std::os::unix::fs::symlink(&target, &rc).expect("linked special rc");
        read_optional_shell_rc(&rc)
            .expect_err("a symlink must not turn a special rc into a blocking read");
    }

    #[cfg(unix)]
    #[test]
    fn shell_rc_regular_symlink_remains_readable() {
        let directory = tempfile::tempdir().expect("private rc fixture");
        let target = directory.path().join("real-bashrc");
        let rc = directory.path().join(".bashrc");
        let content = "# user configuration\neval \"$(omg hook bash)\"\n";
        std::fs::write(&target, content).expect("regular shell config");
        std::os::unix::fs::symlink(&target, &rc).expect("regular rc symlink");
        assert_eq!(
            read_optional_shell_rc(&rc)
                .expect("read a regular symlink")
                .as_deref(),
            Some(content)
        );
    }

    #[cfg(unix)]
    fn check_telemetry_persistence(test_name: &str, enabled: bool, writable: bool) {
        use std::os::unix::fs::PermissionsExt as _;

        if crate::core::testing::run_isolated_test(test_name)
            || Settings::rerun_test_unprivileged(test_name)
        {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "save denial requires an ordinary user"
        );
        let home = tempfile::tempdir().expect("private settings home");
        let config = home.path().join("config");
        std::fs::create_dir(&config).expect("settings directory");
        let settings_path = config.join("config.toml");
        let original = format!("telemetry_enabled = {}\n", !enabled);
        std::fs::write(&settings_path, &original).expect("stored consent");
        // Opening an existing writable lock works in the read-only directory;
        // this tests the actual save error rather than lock creation failure.
        std::fs::write(config.join("config.lock"), "").expect("existing mutation lock");
        if !writable {
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555))
                .expect("deny directory writes");
            let denial = std::fs::write(config.join("permission-control"), "unreachable")
                .expect_err("ordinary-user fixture must deny a new file");
            assert_eq!(denial.kind(), io::ErrorKind::PermissionDenied);
        }
        temp_env::with_vars(
            [
                ("HOME", Some(home.path().as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
            ],
            || {
                let result = apply_telemetry_config(&mut io::stdout(), enabled);
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700))
                    .expect("restore private directory permissions");
                if writable {
                    result.expect("persist selected consent");
                    assert_eq!(
                        Settings::load()
                            .expect("reload saved consent")
                            .telemetry_enabled,
                        enabled
                    );
                } else {
                    assert_eq!(
                        std::fs::read_to_string(&settings_path).expect("original settings remain"),
                        original
                    );
                    result.expect_err("an unpersisted consent change must fail the init operation");
                }
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_opt_in_save_failure_returns_error_and_preserves_consent() {
        check_telemetry_persistence(
            "cli::init::tests::telemetry_opt_in_save_failure_returns_error_and_preserves_consent",
            true,
            false,
        );
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_opt_out_save_failure_returns_error_and_preserves_consent() {
        check_telemetry_persistence(
            "cli::init::tests::telemetry_opt_out_save_failure_returns_error_and_preserves_consent",
            false,
            false,
        );
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_opt_in_persists_in_writable_configuration() {
        check_telemetry_persistence(
            "cli::init::tests::telemetry_opt_in_persists_in_writable_configuration",
            true,
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_opt_out_persists_in_writable_configuration() {
        check_telemetry_persistence(
            "cli::init::tests::telemetry_opt_out_persists_in_writable_configuration",
            false,
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_read_optional_shell_rc_unreadable_errors() {
        if crate::config::Settings::rerun_test_unprivileged(
            "cli::init::tests::test_read_optional_shell_rc_unreadable_errors",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(".zshrc");
        std::fs::write(&path, "eval \"$(omg hook zsh)\"\n").unwrap();
        let original = std::fs::metadata(&path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied =
            std::fs::read_to_string(&path).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        println!(
            "[omg-permission-fixture] test=cli::init::tests::test_read_optional_shell_rc_unreadable_errors uid={} errno=PermissionDenied",
            nix::unistd::geteuid()
        );
        let result = read_optional_shell_rc(&path);
        std::fs::set_permissions(&path, original).expect("restore fixture permissions");
        let error = result.expect_err("unreadable shell rc must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn init_helpers_cover_daemon_skip_build_profile_save_and_env_capture() {
        const NAME: &str =
            "cli::init::tests::init_helpers_cover_daemon_skip_build_profile_save_and_env_capture";
        if !Settings::rerun_test_unprivileged(NAME) {
            assert!(
                !crate::core::is_root(),
                "init helper fixture must run as an ordinary user"
            );
            let mut stdout = io::stdout();
            configure_daemon_startup(&mut stdout, DaemonStartup::Manual)
                .await
                .expect("manual daemon");

            let mut hardened = Settings::default();
            hardened.aur.security_profile = crate::config::AurSecurityProfile::Hardened;
            let cfg = BuildRecommendation {
                makeflags: "-j4".to_string(),
                enable_ccache: true,
                enable_sccache: false,
                disable_secure_makepkg: true,
                build_concurrency: 2,
                explanation: Vec::new(),
            };
            apply_build_config_to_settings(&mut hardened, &cfg);
            assert!(hardened.aur.secure_makepkg);

            let mut standard = Settings::default();
            standard.aur.security_profile = crate::config::AurSecurityProfile::Standard;
            apply_build_config_to_settings(&mut standard, &cfg);
            assert!(!standard.aur.secure_makepkg);

            let mut buf = Vec::new();
            report_build_settings_save_result(&mut buf, Ok(())).expect("ok save");
            let err =
                report_build_settings_save_result(&mut buf, Err(anyhow::anyhow!("disk full")))
                    .expect_err("failed save");
            assert!(err.to_string().contains("Failed to save build settings"));

            let dir = tempfile::tempdir().expect("tempdir");
            let lock = dir.path().join("omg.lock");
            let state = crate::core::env::fingerprint::EnvironmentState {
                schema_version: crate::core::env::fingerprint::EnvironmentState::SCHEMA_VERSION,
                runtimes: std::collections::BTreeMap::new(),
                packages: Vec::new(),
                timestamp: 0,
                hash: String::new(),
            };
            report_env_capture_result(&mut stdout, &lock, Ok(state)).expect("ok capture");
            assert!(lock.is_file());
            report_env_capture_result(&mut stdout, &lock, Err(anyhow::anyhow!("unavailable")))
                .expect("skipped capture");

            let mut stdout2 = io::stdout();
            let mut out_buf = Vec::new();
            let load_default = || Ok(Settings::default());
            let save_noop = |_: &Settings| Ok(());
            apply_build_config_with(&mut out_buf, &cfg, load_default, save_noop)
                .expect("apply build config");
            assert!(
                apply_build_config_with(&mut FailWriter, &cfg, load_default, save_noop).is_err()
            );
            assert!(report_build_settings_save_result(&mut FailWriter, Ok(())).is_err());
            io::Write::flush(&mut FailWriter).expect("flush");

            let cfg_dir = tempfile::tempdir().expect("cfg dir");
            temp_env::with_var("OMG_CONFIG_DIR", Some(cfg_dir.path()), || {
                apply_build_config(&mut stdout2, &cfg).expect("apply build config to isolated dir");
            });
        }
    }

    struct FailWriter;
    impl io::Write for FailWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("write failed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn create_systemd_service_with_writes_unit_and_invokes_systemctl_safely() {
        use std::os::unix::fs::PermissionsExt as _;

        let _ = resolve_systemctl_program();

        let dir = tempfile::tempdir().expect("tempdir");
        let fake_systemctl = dir.path().join("fake-systemctl");
        std::fs::write(&fake_systemctl, "#!/bin/sh\nexit 0\n").expect("write fake systemctl");
        std::fs::set_permissions(&fake_systemctl, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake systemctl");

        let home = dir.path().join("home");
        std::fs::create_dir(&home).expect("mkdir home");
        create_systemd_service_with(&home, || Ok(fake_systemctl.clone()))
            .expect("systemd service setup");
        assert!(home.join(".config/systemd/user/omgd.service").is_file());

        // Exercise create_systemd_service() wrapper safely via a symlinked unit dir.
        let bad_home = dir.path().join("bad-home");
        std::fs::create_dir_all(bad_home.join(".config/systemd")).expect("mkdir systemd");
        std::os::unix::fs::symlink(dir.path(), bad_home.join(".config/systemd/user"))
            .expect("symlink user dir");
        temp_env::with_var("HOME", Some(bad_home.as_os_str()), || {
            assert!(create_systemd_service().is_err());
        });

        // Non-NotFound symlink_metadata error (permission denied on unreadable unit dir for non-root).
        let blocked_dir = dir.path().join("blocked");
        std::fs::create_dir(&blocked_dir).expect("mkdir blocked");
        std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        let err = write_systemd_unit_safely(&blocked_dir, "[Unit]\n");
        std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore 700");
        assert!(crate::core::is_root() || err.is_err());
    }

    #[test]
    fn read_bounded_shell_rc_enforces_size_limit_and_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        assert_eq!(read_bounded_shell_rc(&missing, 32).expect("missing"), None);

        let small = dir.path().join("smallrc");
        std::fs::write(&small, "export X=1\n").expect("write small");
        assert_eq!(
            read_bounded_shell_rc(&small, 32).expect("small").as_deref(),
            Some("export X=1\n")
        );

        let big = dir.path().join("bigrc");
        std::fs::write(&big, "x".repeat(33)).expect("write big");
        let err = read_bounded_shell_rc(&big, 32).expect_err("oversized rc must be rejected");
        assert!(err.to_string().contains("exceeds 32 bytes"));

        let bad_utf8 = dir.path().join("badutf8");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).expect("write bad utf8");
        assert!(read_bounded_shell_rc(&bad_utf8, 32).is_err());

        let subdir = dir.path().join("dirrc");
        std::fs::create_dir(&subdir).expect("mkdir");
        assert!(read_bounded_shell_rc(&subdir, 32).is_err());
    }

    #[test]
    #[serial_test::serial]
    fn write_styled_respects_no_color() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let mut buf = Vec::new();
            write_styled(&mut buf, Color::Green, "ok").expect("write_styled");
            assert_eq!(buf, b"ok");

            let mut save_buf = Vec::new();
            report_build_settings_save_result(&mut save_buf, Ok(())).expect("ok save");
            assert_eq!(save_buf, " ✓\n".as_bytes());
        });
    }

    struct InteractiveTestGuard;

    impl InteractiveTestGuard {
        fn new(forced_terminal: Option<bool>, choices: &[usize]) -> Self {
            TEST_INTERACTIVE_TERMINAL.with(|slot| slot.set(forced_terminal));
            TEST_MENU_CHOICES.with(|slot| {
                let mut queue = slot.borrow_mut();
                queue.clear();
                queue.extend(choices.iter().copied());
            });
            Self
        }
    }

    impl Drop for InteractiveTestGuard {
        fn drop(&mut self) {
            TEST_INTERACTIVE_TERMINAL.with(|slot| slot.set(None));
            TEST_MENU_CHOICES.with(|slot| slot.borrow_mut().clear());
        }
    }

    #[test]
    fn write_menu_line_renders_highlighted_and_plain_lines() {
        let mut buf = Vec::new();
        write_menu_line(&mut buf, "  ▸ bash", true).expect("highlighted menu line");
        write_menu_line(&mut buf, "    zsh", false).expect("plain menu line");
        let rendered = String::from_utf8(buf).expect("valid utf-8");
        assert!(rendered.contains("bash"));
        assert!(rendered.contains("zsh\r\n"));
    }

    #[test]
    #[serial_test::serial]
    fn select_build_config_with_renders_recommendations_for_arch_and_skips_other_distros() {
        let mut stdout = io::stdout();
        let skipped = select_build_config_with(
            &mut stdout,
            crate::core::env::distro::Distro::MacOS,
            SystemInfo::detect,
        )
        .expect("macos skip");
        assert!(skipped.is_none());

        let _guard = InteractiveTestGuard::new(None, &[0, 1]);
        let applied =
            select_build_config_with(&mut stdout, crate::core::env::distro::Distro::Arch, || {
                Ok(SystemInfo {
                    cpu_cores: 8,
                    ram_gb: 16.0,
                    kernel: "6.12.0".to_string(),
                    ccache_available: true,
                    sccache_available: false,
                    distcc_available: false,
                })
            })
            .expect("arch apply");
        let rec = applied.expect("recommendation selected");
        assert!(rec.enable_ccache);
        assert_eq!(rec.build_concurrency, 4);

        let declined =
            select_build_config_with(&mut stdout, crate::core::env::distro::Distro::Arch, || {
                Ok(SystemInfo {
                    cpu_cores: 2,
                    ram_gb: 4.0,
                    kernel: "6.12.0".to_string(),
                    ccache_available: false,
                    sccache_available: true,
                    distcc_available: true,
                })
            })
            .expect("arch decline");
        assert!(declined.is_none());
    }

    #[test]
    #[serial_test::serial]
    fn run_interactive_executes_full_wizard_flow_with_scripted_menus() {
        const NAME: &str =
            "cli::init::tests::run_interactive_executes_full_wizard_flow_with_scripted_menus";
        let _ = (!Settings::rerun_test_unprivileged(NAME)).then(|| {
            assert!(
                !crate::core::is_root(),
                "interactive init fixture must run as an ordinary user"
            );
            let _ = interactive_terminal_available();

            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            let config = dir.path().join("config");
            std::fs::create_dir_all(&home).expect("mkdir home");
            std::fs::create_dir_all(&config).expect("mkdir config");

            let mut choices = vec![1, 3, 0];
            choices.extend(
                supports_aur_build_config(crate::core::env::distro::detect_distro()).then_some(1),
            );
            choices.push(1);
            let _guard = InteractiveTestGuard::new(Some(true), &choices);

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            temp_env::with_vars(
                [
                    ("HOME", Some(home.as_os_str())),
                    ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                    ("SHELL", Some(std::ffi::OsStr::new("/bin/bash"))),
                    ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new("1"))),
                ],
                || {
                    rt.block_on(run_interactive(false, false))
                        .expect("interactive wizard flow");
                },
            );

            let bashrc = std::fs::read_to_string(home.join(".bashrc")).expect("bashrc created");
            assert!(bashrc.contains("omg hook bash"));

            let _ =
                (!std::io::stdin().is_terminal() && !std::io::stdout().is_terminal()).then(|| {
                    run_menu(
                        &mut io::stdout(),
                        &[0usize],
                        0,
                        std::string::ToString::to_string,
                    )
                });
        });
    }
}
