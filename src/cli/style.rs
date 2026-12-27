//! Consistent styling utilities for OMG CLI output
//!
//! All output should use these helpers for consistent UX.
//!
//! ## Features
//! - **`NO_COLOR` support**: Respects the [NO_COLOR standard](https://no-color.org/)
//! - **TTY detection**: Auto-detects terminal capabilities
//! - **Accessibility**: WCAG AA compliant contrast ratios

use std::env;
use std::sync::LazyLock;
#[cfg(not(test))]
use std::sync::OnceLock;

use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;
use supports_color::Stream;

// ═══════════════════════════════════════════════════════════════════════════
// COLOR DETECTION & CONFIGURATION
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(not(test))]
static COLORS_ENABLED_CACHE: OnceLock<bool> = OnceLock::new();
#[cfg(not(test))]
static STDERR_COLORS_ENABLED_CACHE: OnceLock<bool> = OnceLock::new();
#[cfg(not(test))]
static USE_UNICODE_CACHE: OnceLock<bool> = OnceLock::new();

/// Detect if colors should be enabled for `stdout`.
///
/// Follows the [NO_COLOR standard](https://no-color.org/) and detects TTY support.
#[must_use]
pub fn colors_enabled() -> bool {
    #[cfg(test)]
    {
        detect_colors_enabled_for(Stream::Stdout)
    }

    #[cfg(not(test))]
    {
        *COLORS_ENABLED_CACHE.get_or_init(|| detect_colors_enabled_for(Stream::Stdout))
    }
}

/// Detect if colors should be enabled for `stderr`.
///
/// Follows the [NO_COLOR standard](https://no-color.org/) and `OMG_COLORS`
/// overrides, then probes `stderr` rather than `stdout` so redirecting
/// `stderr` while `stdout` remains a TTY does not leak ANSI escapes.
#[must_use]
pub fn colors_enabled_for_stderr() -> bool {
    #[cfg(test)]
    {
        detect_colors_enabled_for(Stream::Stderr)
    }

    #[cfg(not(test))]
    {
        *STDERR_COLORS_ENABLED_CACHE.get_or_init(|| detect_colors_enabled_for(Stream::Stderr))
    }
}

fn detect_colors_enabled_for(stream: Stream) -> bool {
    if env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
        return false;
    }

    if let Ok(val) = env::var("OMG_COLORS") {
        if matches!(val.as_str(), "never" | "0" | "false") {
            return false;
        }
        if matches!(val.as_str(), "always" | "1" | "true") {
            return true;
        }
    }

    supports_color::on(stream).is_some_and(|level| level.has_basic)
}

/// Check if unicode icons should be used
#[must_use]
pub fn use_unicode() -> bool {
    #[cfg(test)]
    {
        detect_use_unicode()
    }

    #[cfg(not(test))]
    {
        *USE_UNICODE_CACHE.get_or_init(detect_use_unicode)
    }
}

fn detect_use_unicode() -> bool {
    if let Ok(val) = env::var("OMG_UNICODE") {
        return val != "0" && val != "false";
    }

    colors_enabled()
}

// ═══════════════════════════════════════════════════════════════════════════
// CONDITIONAL STYLING HELPERS
// ═══════════════════════════════════════════════════════════════════════════

/// Apply color only if colors are enabled
#[inline]
#[must_use]
pub fn maybe_color(text: &str, f: impl Fn(&str) -> String) -> String {
    if colors_enabled() {
        f(text)
    } else {
        text.to_string()
    }
}

/// Get an icon (unicode or ASCII fallback)
#[inline]
#[must_use]
fn icon(unicode: &str, ascii: &str) -> String {
    if use_unicode() {
        unicode.to_string()
    } else {
        ascii.to_string()
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// TEXT FORMATTING
// ═══════════════════════════════════════════════════════════════════════════

/// Header with arrow prefix (e.g., "==> Installing packages")
#[must_use]
pub fn header(msg: &str) -> String {
    maybe_color(msg, |m| format!("{} {}", "==>".magenta().bold(), m.bold()))
}

fn strip_status_prefix<'a>(message: &'a str, unicode: &str) -> &'a str {
    message
        .strip_prefix(unicode)
        .map_or(message, str::trim_start)
}

fn format_status(msg: &str, unicode: &str, ascii: &str, color: impl Fn(&str) -> String) -> String {
    maybe_color(msg, |message| {
        let message = strip_status_prefix(message, unicode);
        let glyph = icon(unicode, ascii);
        let styled_icon = color(&glyph);
        if message.is_empty() {
            styled_icon
        } else {
            format!("{styled_icon} {message}")
        }
    })
}

/// Success message with checkmark
#[must_use]
pub fn success(msg: &str) -> String {
    format_status(msg, "✓", "OK", |s| s.green().bold().to_string())
}

/// Error message with X
#[must_use]
pub fn error(msg: &str) -> String {
    format_status(msg, "✗", "X", |s| s.red().bold().to_string())
}

/// Info message with i
#[must_use]
pub fn info(msg: &str) -> String {
    format_status(msg, "ℹ", "i", |s| s.blue().bold().to_string())
}

/// Warning message with triangle
#[must_use]
pub fn warning(msg: &str) -> String {
    format_status(msg, "⚠", "!", |s| s.yellow().bold().to_string())
}

/// Arrow prefix for sub-items
#[must_use]
pub fn arrow(msg: &str) -> String {
    format_status(msg, "→", ">", |s| s.cyan().bold().to_string())
}

/// Bold text for labels and totals.
#[must_use]
pub fn emphasis(msg: &str) -> String {
    maybe_color(msg, |message| message.bold().to_string())
}

/// Cyan accent text for identifiers and directional markers.
#[must_use]
pub fn accent(msg: &str) -> String {
    maybe_color(msg, |message| message.cyan().to_string())
}

/// Green text for positive state without adding an icon.
#[must_use]
pub fn positive(msg: &str) -> String {
    maybe_color(msg, |message| message.green().to_string())
}

/// Red text for negative state without adding an icon.
#[must_use]
pub fn negative(msg: &str) -> String {
    maybe_color(msg, |message| message.red().to_string())
}

/// Yellow text for caution state without adding an icon.
#[must_use]
pub fn caution(msg: &str) -> String {
    maybe_color(msg, |message| message.yellow().to_string())
}

/// Magenta accent text for community-provided values.
#[must_use]
pub fn community(msg: &str) -> String {
    maybe_color(msg, |message| message.magenta().to_string())
}

/// Blue informational text without adding a status icon.
#[must_use]
pub fn informative(msg: &str) -> String {
    maybe_color(msg, |message| message.blue().to_string())
}

/// Dimmed/muted text.
#[must_use]
pub fn dim(msg: &str) -> String {
    maybe_color(msg, |m| m.dimmed().to_string())
}

/// Inline code/command formatting
#[must_use]
pub fn command(cmd: &str) -> String {
    maybe_color(cmd, |c| format!("`{}`", c.cyan()))
}

/// Remove terminal-control and bidi-override characters from remote text.
///
/// Package metadata is untrusted and must not move the cursor, set terminal
/// state, create hidden OSC links, reorder the visible command line, or
/// smuggle invisible characters that spoof visible content.
#[must_use]
pub fn sanitize_terminal_text(text: &str) -> String {
    text.chars()
        .filter(|&character| terminal_character_allowed(character))
        .collect()
}

/// Remove terminal-control and bidi-override characters while preserving
/// explicit `\n` line breaks for multi-line messages and panels.
#[must_use]
pub(crate) fn sanitize_terminal_multiline(text: &str) -> String {
    text.split('\n')
        .map(sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Remove terminal controls and private URL components from a diagnostic line.
#[must_use]
pub(crate) fn sanitize_terminal_diagnostic(line: &str) -> String {
    static URL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?i)(?:https?|ftps?)://[^\s"<>]+"#).expect("diagnostic URL pattern")
    });
    let text = sanitize_terminal_text(line);
    match URL.replace_all(&text, |captures: &regex::Captures<'_>| {
        crate::core::http::redact_url(&captures[0])
    }) {
        std::borrow::Cow::Borrowed(_) => text,
        std::borrow::Cow::Owned(redacted) => redacted,
    }
}

// Preserve the owned callback's coverage ownership; exhaustive scalar parity prevents drift.
#[must_use]
pub(crate) fn terminal_character_allowed(character: char) -> bool {
    !character.is_control()
        && !matches!(
            character,
            // Bidi embedding/override/isolate + Arabic Letter Mark (UAX #9 / Trojan Source)
            '\u{061c}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                // Soft hyphen, combining grapheme joiner, Mongolian vowel separator,
                // zero-width & deprecated Cf invisible formatting characters
                | '\u{00ad}'
                | '\u{034f}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2060}'..='\u{2064}'
                | '\u{206a}'..='\u{206f}'
                // Unicode line/paragraph separator (breaks single-line layout)
                | '\u{2028}' | '\u{2029}'
                // Zero-width no-break space / BOM in the middle of text
                | '\u{feff}'
                // Unicode Tag characters (invisible ASCII smuggling, Cf)
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[must_use]
#[cfg(any(feature = "arch", test))]
pub(crate) fn display_terminal_text(text: &str) -> impl std::fmt::Display + '_ {
    struct TerminalText<'a>(&'a str);

    impl std::fmt::Display for TerminalText<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            use std::fmt::Write as _;

            for character in self.0.chars().filter(|c| terminal_character_allowed(*c)) {
                formatter.write_char(character)?;
            }
            Ok(())
        }
    }

    TerminalText(text)
}

/// URL formatting (underlined blue)
#[must_use]
pub fn url(link: &str) -> String {
    maybe_color(link, |l| l.underline().blue().to_string())
}

/// Package name (bold white)
#[must_use]
pub fn package(name: &str) -> String {
    maybe_color(name, |n| n.white().bold().to_string())
}

/// Version string (green)
#[must_use]
pub fn version(ver: &str) -> String {
    maybe_color(ver, |v| v.green().to_string())
}

/// Runtime name (cyan)
#[must_use]
pub fn runtime(name: &str) -> String {
    maybe_color(name, |n| n.cyan().bold().to_string())
}

/// File path (yellow)
#[must_use]
pub fn path(p: &str) -> String {
    maybe_color(p, |path| path.yellow().to_string())
}

/// Size formatting (e.g., "1.5 MB")
#[must_use]
pub fn size(bytes: u64) -> String {
    crate::core::format::format_bytes(bytes)
}

// ═══════════════════════════════════════════════════════════════════════════
// PROGRESS INDICATORS
// ═══════════════════════════════════════════════════════════════════════════

/// Create a spinner for indeterminate progress
#[must_use]
#[expect(clippy::expect_used, clippy::literal_string_with_formatting_args)] // Static indicatif templates are always valid; braces are template syntax not Rust format args
pub fn spinner(msg: &str) -> ProgressBar {
    let msg = sanitize_terminal_text(msg);
    let mode = crate::cli::modern_ui::output_mode();
    if mode == crate::cli::modern_ui::OutputMode::Quiet {
        let pb = ProgressBar::hidden();
        pb.set_message(msg);
        return pb;
    }
    let pb = crate::cli::modern_ui::register_spinner(ProgressBar::new_spinner());

    // Use appropriate spinner style based on terminal capabilities
    let tick_chars = if use_unicode() {
        "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    } else {
        "-\\|/"
    };

    let template = if colors_enabled_for_stderr() {
        "{spinner:.cyan} {msg}"
    } else {
        "{spinner} {msg}"
    };

    pb.set_style(
        ProgressStyle::default_spinner()
            .template(template)
            .expect("static template")
            .tick_chars(tick_chars),
    );
    pb.set_message(msg);
    if mode == crate::cli::modern_ui::OutputMode::Interactive {
        pb.enable_steady_tick(std::time::Duration::from_millis(80));
    }
    pb
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use temp_env;

    #[test]
    #[serial]
    fn spinner_keeps_the_message_until_finished() {
        for (color, unicode) in [("always", "1"), ("never", "0")] {
            temp_env::with_vars(
                [
                    ("NO_COLOR", None),
                    ("OMG_COLORS", Some(color)),
                    ("OMG_UNICODE", Some(unicode)),
                ],
                || {
                    let progress = spinner("Checking package sources");
                    assert_eq!(progress.message(), "Checking package sources");
                    assert!(!progress.is_finished());
                    progress.finish_and_clear();
                    assert!(progress.is_finished());
                },
            );
        }
    }

    #[test]
    #[serial]
    fn test_no_color_disables_colors() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            assert!(!colors_enabled());
        });
    }

    #[test]
    #[serial]
    fn test_empty_no_color_does_not_disable_colors() {
        temp_env::with_vars(
            [("NO_COLOR", Some("")), ("OMG_COLORS", Some("always"))],
            || {
                assert!(colors_enabled());
            },
        );
    }

    #[test]
    #[serial]
    fn test_omg_colors_always_enables() {
        temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some("always"))], || {
            assert!(colors_enabled());
        });
        for alias in ["1", "true"] {
            temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some(alias))], || {
                assert!(colors_enabled(), "OMG_COLORS={alias}");
            });
        }
    }

    #[test]
    #[serial]
    fn test_omg_colors_never_disables() {
        temp_env::with_var("OMG_COLORS", Some("never"), || {
            assert!(!colors_enabled());
        });
        for alias in ["0", "false"] {
            temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some(alias))], || {
                assert!(!colors_enabled(), "OMG_COLORS={alias}");
            });
        }
    }

    #[test]
    #[serial]
    fn semantic_text_styles_are_plain_when_colors_are_disabled() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            for (rendered, expected) in [
                (emphasis("label"), "label"),
                (accent("accent"), "accent"),
                (positive("positive"), "positive"),
                (negative("negative"), "negative"),
                (caution("caution"), "caution"),
                (community("community"), "community"),
                (informative("informative"), "informative"),
            ] {
                assert!(!rendered.contains("\u{1b}["), "{rendered:?}");
                assert_eq!(rendered, expected);
            }
        });
    }

    #[test]
    #[serial]
    fn semantic_text_styles_honor_forced_color() {
        temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some("always"))], || {
            for (rendered, expected) in [
                (emphasis("label"), "label"),
                (accent("accent"), "accent"),
                (positive("positive"), "positive"),
                (negative("negative"), "negative"),
                (caution("caution"), "caution"),
                (community("community"), "community"),
                (informative("informative"), "informative"),
            ] {
                assert!(rendered.contains("\u{1b}["), "{rendered:?}");
                assert_eq!(console::strip_ansi_codes(&rendered), expected);
            }
        });
    }

    #[test]
    #[serial]
    fn status_helpers_do_not_duplicate_existing_icons() {
        temp_env::with_vars(
            [
                ("NO_COLOR", None),
                ("OMG_COLORS", Some("always")),
                ("OMG_UNICODE", Some("1")),
            ],
            || {
                for (rendered, expected) in [
                    (success("completed"), "✓ completed"),
                    (error("failed"), "✗ failed"),
                    (warning("check this"), "⚠ check this"),
                    (info("details"), "ℹ details"),
                ] {
                    assert_eq!(console::strip_ansi_codes(&rendered), expected);
                }
                for (rendered, icon) in [
                    (success("✓"), '✓'),
                    (success("✓ completed"), '✓'),
                    (error("✗"), '✗'),
                    (warning("⚠"), '⚠'),
                    (info("ℹ"), 'ℹ'),
                ] {
                    assert_eq!(rendered.matches(icon).count(), 1, "{rendered:?}");
                }
            },
        );
        temp_env::with_vars(
            [
                ("NO_COLOR", None),
                ("OMG_COLORS", Some("always")),
                ("OMG_UNICODE", Some("0")),
            ],
            || {
                let rendered = success("✓ completed");
                assert!(!rendered.contains('✓'), "{rendered:?}");
                assert_eq!(rendered.matches("OK").count(), 1, "{rendered:?}");
            },
        );
    }

    #[test]
    fn streaming_terminal_text_matches_owned_sanitization_for_every_unicode_scalar() {
        for character in (0..=0x0010_ffff).filter_map(char::from_u32) {
            let codepoint = u32::from(character);
            let mut bytes = [0; 4];
            let input = character.encode_utf8(&mut bytes);
            assert_eq!(
                display_terminal_text(input).to_string(),
                sanitize_terminal_text(input),
                "terminal filters differ for U+{codepoint:04X}"
            );
        }
    }

    #[test]
    fn streaming_terminal_text_matches_owned_sanitization() {
        for input in [
            "plain visible text",
            "core\u{1b}]0;pwn\u{202e}db\u{7}\n",
            "x\u{200b}y\u{200c}z\u{2060}w\u{feff}",
            "one\u{2028}two\u{2029}three",
            "é 日本語 🎉",
        ] {
            assert_eq!(
                display_terminal_text(input).to_string(),
                sanitize_terminal_text(input)
            );
        }
    }

    #[test]
    fn test_sanitize_strips_terminal_control_and_osc_bytes() {
        let cleaned = sanitize_terminal_text("core\u{1b}]0;pwn\u{202e}db\u{7}");
        assert_eq!(cleaned, "core]0;pwndb");
        assert!(!cleaned.chars().any(char::is_control));
    }

    #[test]
    fn test_sanitize_strips_bidi_overrides_and_isolates() {
        let cleaned = sanitize_terminal_text("a\u{202a}b\u{202c}c\u{2066}d\u{2069}e");
        assert_eq!(cleaned, "abcde");
    }

    #[test]
    fn test_sanitize_strips_invisible_characters() {
        let cleaned = sanitize_terminal_text(
            "x\u{200b}y\u{200c}z\u{200d}w\u{200e}v\u{200f}u\u{2060}t\u{2061}s\u{2064}r\u{feff}q",
        );
        assert_eq!(cleaned, "xyzwvutsrq");
    }

    #[test]
    fn test_sanitize_strips_line_and_paragraph_separators() {
        let cleaned = sanitize_terminal_text("one\u{2028}two\u{2029}three");
        assert_eq!(cleaned, "onetwothree");
    }

    #[test]
    fn test_sanitize_preserves_visible_multibyte_text() {
        let cleaned = sanitize_terminal_text("v1.2.3 — ✓ 日本語 emoji 🎉 width →");
        assert_eq!(cleaned, "v1.2.3 — ✓ 日本語 emoji 🎉 width →");
    }

    #[test]
    #[serial_test::serial]
    fn test_unicode_icons() {
        temp_env::with_var("OMG_UNICODE", Some("1"), || {
            assert_eq!(icon("✓", "OK"), "✓");
        });

        temp_env::with_var("OMG_UNICODE", Some("0"), || {
            assert_eq!(icon("✓", "OK"), "OK");
        });
    }

    #[test]
    fn untrusted_terminal_text_cannot_emit_controls_or_bidi_overrides() {
        assert_eq!(
            sanitize_terminal_text("safe\x1b]52;c;secret\x07\ntext\u{202e}txt"),
            "safe]52;c;secrettexttxt"
        );
    }

    #[test]
    fn sanitize_terminal_multiline_preserves_newlines_and_strips_controls() {
        assert_eq!(
            sanitize_terminal_multiline("line1\x1b[31m\nline2\u{202e}\x07\r\nline3"),
            "line1[31m\nline2\nline3"
        );
    }

    #[test]
    fn test_size_formatting() {
        assert_eq!(size(500), "500 B");
        assert_eq!(size(1024), "1.0 KB");
        assert_eq!(size(1024 * 1024), "1.0 MB");
        assert_eq!(size(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(size(1024_u64.pow(4)), "1.0 TB");
    }

    #[test]
    #[serial_test::serial]
    fn spinner_is_hidden_in_quiet_mode() {
        crate::cli::modern_ui::configure_output(0, true);
        let pb = spinner("quiet work");
        assert!(pb.is_hidden());
        crate::cli::modern_ui::configure_output(0, false);
    }

    #[test]
    #[serial]
    fn spinner_sanitizes_message_and_respects_plain_mode() {
        crate::cli::modern_ui::configure_output(0, false);
        let pb = spinner("Checking \x1b]0;pwn\x07pkg\u{202e}");
        assert_eq!(pb.message(), "Checking ]0;pwnpkg");
        pb.finish_and_clear();
    }

    #[test]
    #[serial]
    fn colors_enabled_for_stderr_respects_overrides_and_probes_stderr() {
        temp_env::with_vars(
            [("NO_COLOR", Some("1")), ("OMG_COLORS", None::<&str>)],
            || {
                assert!(!colors_enabled_for_stderr());
            },
        );
        temp_env::with_vars(
            [("NO_COLOR", Some("")), ("OMG_COLORS", Some("always"))],
            || {
                assert!(colors_enabled_for_stderr());
            },
        );
        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("never"))],
            || {
                assert!(!colors_enabled_for_stderr());
            },
        );
        temp_env::with_vars(
            [
                ("NO_COLOR", None::<&str>),
                ("OMG_COLORS", None::<&str>),
                ("CLICOLOR_FORCE", Some("1")),
                ("FORCE_COLOR", None::<&str>),
            ],
            || {
                assert!(colors_enabled());
                assert!(colors_enabled_for_stderr());
            },
        );
        temp_env::with_vars(
            [
                ("NO_COLOR", None::<&str>),
                ("OMG_COLORS", None::<&str>),
                ("CLICOLOR_FORCE", None::<&str>),
                ("FORCE_COLOR", None::<&str>),
            ],
            || {
                assert_eq!(
                    colors_enabled_for_stderr(),
                    supports_color::on(Stream::Stderr).is_some_and(|level| level.has_basic)
                );
            },
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stderr_color_probe_does_not_leak_when_stdout_is_tty_and_stderr_is_piped() {
        use std::process::{Command, Stdio};

        if std::env::var_os("OMG_STDERR_COLOR_PROBE_CHILD").is_some() {
            assert!(colors_enabled(), "TTY stdout should enable stdout colors");
            assert!(
                !colors_enabled_for_stderr(),
                "piped stderr must not inherit TTY stdout colors"
            );
            return;
        }

        let pty = nix::pty::openpty(None, None).expect("open PTY for stdout");
        for descriptor in [&pty.master, &pty.slave] {
            nix::fcntl::fcntl(
                descriptor,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .expect("close PTY descriptors on exec");
        }
        let executable = std::env::current_exe().expect("current test executable");
        let mut command = Command::new(executable);
        command
            .args([
                "--exact",
                "cli::style::tests::stderr_color_probe_does_not_leak_when_stdout_is_tty_and_stderr_is_piped",
                "--nocapture",
            ])
            .env("OMG_STDERR_COLOR_PROBE_CHILD", "1")
            .env("TERM", "xterm-256color")
            .stdin(Stdio::null())
            .stdout(Stdio::from(pty.slave))
            .stderr(Stdio::piped());
        for var in [
            "NO_COLOR",
            "OMG_COLORS",
            "FORCE_COLOR",
            "CLICOLOR_FORCE",
            "CLICOLOR",
            "IGNORE_IS_TERMINAL",
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "CIRCLECI",
            "TRAVIS",
            "APPVEYOR",
            "BUILDKITE",
            "TF_BUILD",
            "TEAMCITY_VERSION",
            "CODEBUILD_BUILD_ID",
            "GITEA_ACTIONS",
        ] {
            command.env_remove(var);
        }
        let child = command.spawn().expect("spawn color probe child");
        drop(command);
        let output = child
            .wait_with_output()
            .expect("wait for color probe child");
        drop(pty.master);
        assert!(
            output.status.success(),
            "child stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
