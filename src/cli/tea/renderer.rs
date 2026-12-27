//! Renderer for Bubble Tea-style CLI output
//!
//! Handles styled output using the existing UI primitives.

use owo_colors::OwoColorize;
use std::io::{self, BufWriter, Write};

/// Renderer for CLI output with styling
///
/// The renderer handles all output operations using the existing
/// UI primitives for consistent styling across the application.
pub struct Renderer<W: Write = BufWriter<io::Stdout>> {
    writer: W,
    no_color: bool,
}

impl Default for Renderer {
    fn default() -> Self {
        Self::new()
    }
}

fn colors_disabled() -> bool {
    // Single source of truth: NO_COLOR handling, OMG_COLORS overrides, and
    // TTY detection live in the project style helper.
    !crate::cli::style::colors_enabled()
}

fn is_quiet() -> bool {
    crate::cli::modern_ui::output_mode() == crate::cli::modern_ui::OutputMode::Quiet
}

impl Renderer<BufWriter<io::Stdout>> {
    /// Create a new renderer writing to stdout
    #[must_use]
    pub fn new() -> Self {
        Self {
            writer: BufWriter::new(io::stdout()),
            no_color: colors_disabled(),
        }
    }
}

impl<W: Write> Renderer<W> {
    /// Create a renderer with a custom writer
    #[must_use]
    pub fn with_writer(writer: W) -> Self {
        Self {
            writer,
            no_color: colors_disabled(),
        }
    }

    /// Flush the buffer
    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    /// Print text with newline
    pub fn println(&mut self, text: &str) -> io::Result<()> {
        writeln!(self.writer, "{text}")
    }

    /// Render a view (full output string)
    pub fn render(&mut self, view: &str) -> io::Result<()> {
        self.println(view)?;
        self.flush()
    }

    /// Print an info message
    pub fn info(&mut self, msg: &str) -> io::Result<()> {
        if is_quiet() {
            return Ok(());
        }
        let msg = crate::cli::style::sanitize_terminal_multiline(msg);
        if self.no_color {
            writeln!(self.writer, "  ℹ {msg}")
        } else {
            writeln!(self.writer, "  {} {}", "ℹ".blue().bold(), msg)
        }
    }

    /// Print a success message
    pub fn success(&mut self, msg: &str) -> io::Result<()> {
        if is_quiet() {
            return Ok(());
        }
        let msg = crate::cli::style::sanitize_terminal_multiline(msg);
        if self.no_color {
            writeln!(self.writer, "  ✓ {msg}")
        } else {
            writeln!(self.writer, "  {} {}", "✓".green().bold(), msg)
        }
    }

    /// Print a warning message
    pub fn warning(&mut self, msg: &str) -> io::Result<()> {
        let msg = crate::cli::style::sanitize_terminal_multiline(msg);
        if self.no_color {
            writeln!(self.writer, "  ⚠ {msg}")
        } else {
            writeln!(self.writer, "  {} {}", "⚠".yellow().bold(), msg)
        }
    }

    /// Print styled text honoring [`crate::cli::tea::TextStyle`]
    pub fn styled_text(&mut self, config: &crate::cli::tea::StyledTextConfig) -> io::Result<()> {
        let text = crate::cli::style::sanitize_terminal_multiline(&config.text);
        if self.no_color {
            return writeln!(self.writer, "  {text}");
        }
        use crate::cli::tea::TextStyle;
        use crate::cli::ui::{Color, Style};
        let style = match config.style {
            TextStyle::Bold => Style::new().foreground(Color::White).bold(true),
            TextStyle::Success => Style::new().foreground(Color::Green).bold(true),
            TextStyle::Info => Style::new().foreground(Color::Cyan),
            TextStyle::Muted => Style::new().foreground(Color::Gray),
        };
        writeln!(self.writer, "  {}", style.render(&text))
    }

    /// Print a styled header
    pub fn header(&mut self, title: &str, body: &str) -> io::Result<()> {
        if is_quiet() {
            return Ok(());
        }
        writeln!(
            self.writer,
            "{}",
            crate::cli::modern_ui::phase_header_text(title, body)
        )
    }

    /// Print a styled card with content.
    ///
    /// Rendered into the buffered writer (never straight to stdout) so output
    /// stays ordered relative to other commands sharing this renderer.
    pub fn card(&mut self, title: &str, content: &[String]) -> io::Result<()> {
        use comfy_table::Table;
        use comfy_table::modifiers::UTF8_ROUND_CORNERS;
        use comfy_table::presets::UTF8_FULL;

        let title = crate::cli::style::sanitize_terminal_text(title);
        let mut table = Table::new();
        let rendered_title = if self.no_color {
            title
        } else {
            crate::cli::ui::Style::new().bold(true).render(&title)
        };
        table
            .load_preset(UTF8_FULL)
            .apply_modifier(UTF8_ROUND_CORNERS)
            .set_header(vec![rendered_title]);
        for line in content {
            table.add_row(vec![crate::cli::style::sanitize_terminal_multiline(line)]);
        }
        writeln!(self.writer, "\n{table}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_renderer_println() {
        let mut cursor = Cursor::new(Vec::new());
        let mut renderer = Renderer::with_writer(&mut cursor);

        renderer.println("hello").unwrap();
        renderer.println("world").unwrap();

        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert_eq!(output, "hello\nworld\n");
    }

    #[test]
    fn test_renderer_flush() {
        struct SharedSink(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

        impl Write for SharedSink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.borrow_mut().write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.borrow_mut().flush()
            }
        }

        struct FlushFailure;

        impl Write for FlushFailure {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                io::sink().write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "literal fixture flush failure",
                ))
            }
        }

        let mut cursor = Cursor::new(Vec::new());
        let mut renderer = Renderer::with_writer(&mut cursor);

        renderer.println("test").unwrap();
        renderer.flush().unwrap();

        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert_eq!(output, "test\n");

        let published = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let buffered = BufWriter::new(SharedSink(std::rc::Rc::clone(&published)));
        let mut buffered_renderer = Renderer::with_writer(buffered);
        buffered_renderer.println("test").unwrap();
        assert!(
            published.borrow().is_empty(),
            "the fixture must buffer bytes before the explicit renderer flush"
        );
        buffered_renderer.flush().unwrap();
        assert_eq!(
            published.borrow().as_slice(),
            b"test\n",
            "renderer flush must publish the buffered bytes while the writer is alive"
        );

        let mut failing_renderer = Renderer::with_writer(FlushFailure);
        failing_renderer
            .println("write succeeds before flush failure")
            .unwrap();
        let error = failing_renderer
            .flush()
            .expect_err("renderer flush must preserve the writer error");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "literal fixture flush failure");
    }

    #[test]
    #[serial_test::serial]
    fn card_does_not_emit_ansi_when_no_color_is_set() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer
                .card("Title", &["content".to_string()])
                .expect("card renders");
            let output = String::from_utf8(cursor.into_inner()).expect("UTF-8 output");
            assert!(output.contains("Title"));
            assert!(output.contains("content"));
            assert!(!output.contains('\u{1b}'));
        });
    }

    #[test]
    #[serial_test::serial]
    fn header_uses_a_bar_instead_of_a_filled_badge() {
        crate::cli::modern_ui::configure_output(0, false);
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer
                .header("Why", "for pacman")
                .expect("header renders");
            let output = String::from_utf8(cursor.into_inner()).expect("UTF-8 output");
            assert!(output.contains("Why"));
            assert!(output.contains("for pacman"));
            assert!(output.contains('|') || output.contains('┃'));
            assert!(!output.contains("📦"));
        });
    }

    #[test]
    fn test_render_view() {
        let mut cursor = Cursor::new(Vec::new());
        let mut renderer = Renderer::with_writer(&mut cursor);

        renderer.render("Current count: 42").unwrap();

        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert_eq!(output, "Current count: 42\n");
    }

    #[test]
    #[serial_test::serial]
    fn test_info_message() {
        crate::cli::modern_ui::configure_output(0, false);
        let mut cursor = Cursor::new(Vec::new());
        let mut renderer = Renderer::with_writer(&mut cursor);

        renderer.info("Processing...").unwrap();

        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert!(output.contains("Processing"));
    }

    #[test]
    #[serial_test::serial]
    fn test_success_message() {
        crate::cli::modern_ui::configure_output(0, false);
        let mut cursor = Cursor::new(Vec::new());
        let mut renderer = Renderer::with_writer(&mut cursor);

        renderer.success("Done!").unwrap();

        let output = String::from_utf8(cursor.into_inner()).unwrap();
        assert!(output.contains("Done"));
    }

    /// Regression: card/step/kv/list/tip used to write straight to stdout,
    /// letting a buffered `println` from an earlier command appear *after*
    /// the card. Everything must flow through the writer in call order.
    #[test]
    fn card_and_println_stay_in_call_order_through_the_writer() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer.println("before").unwrap();
            renderer.card("My Card", &["row".to_string()]).unwrap();
            renderer.println("after").unwrap();
            renderer.flush().unwrap();
        }
        let output = String::from_utf8(cursor.into_inner()).unwrap();
        let before = output.find("before").expect("println output present");
        let card = output.find("My Card").expect("card present");
        let after = output.find("after").expect("trailing println present");
        assert!(before < card && card < after, "out of order: {output:?}");
    }

    #[test]
    #[serial_test::serial]
    fn styled_text_renders_all_styles_and_sanitizes_controls() {
        use crate::cli::tea::{StyledTextConfig, TextStyle};

        temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some("always"))], || {
            for style in [
                TextStyle::Bold,
                TextStyle::Success,
                TextStyle::Info,
                TextStyle::Muted,
            ] {
                let mut cursor = Cursor::new(Vec::new());
                let mut renderer = Renderer::with_writer(&mut cursor);
                renderer
                    .styled_text(&StyledTextConfig {
                        text: "hello\x1b]0;pwn\x07".to_string(),
                        style,
                    })
                    .unwrap();
                let output = String::from_utf8(cursor.into_inner()).unwrap();
                assert!(
                    output.contains("\u{1b}["),
                    "expected ANSI style: {output:?}"
                );
                assert_eq!(console::strip_ansi_codes(&output), "  hello]0;pwn\n");
            }
        });

        temp_env::with_var("NO_COLOR", Some("1"), || {
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer
                .styled_text(&StyledTextConfig {
                    text: "plain\u{202e}".to_string(),
                    style: TextStyle::Muted,
                })
                .unwrap();
            let output = String::from_utf8(cursor.into_inner()).unwrap();
            assert_eq!(output, "  plain\n");
        });
    }

    #[test]
    #[serial_test::serial]
    fn renderer_sanitizes_info_success_warning_and_card_title() {
        crate::cli::modern_ui::configure_output(0, false);
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer.info("i\x1b]0;pwn\x07").unwrap();
            renderer.success("s\u{202e}").unwrap();
            renderer.warning("w\x1b[31m").unwrap();
            renderer
                .card(
                    "Title\x1b[31m",
                    &["row1 \x1b]52;c;secret\x07\nrow2 \u{202e}spoof".to_string()],
                )
                .unwrap();
            let output = String::from_utf8(cursor.into_inner()).unwrap();
            assert!(!output.contains('\u{1b}'), "{output:?}");
            assert!(!output.contains('\u{07}'), "{output:?}");
            assert!(!output.contains('\u{202e}'), "{output:?}");
            assert!(output.contains("i]0;pwn"));
            assert!(output.contains("w[31m"));
            assert!(output.contains("Title[31m"));
            assert!(output.contains("row1 ]52;c;secret"));
            assert!(output.contains("row2 spoof"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn renderer_honors_quiet_mode_for_decorative_output() {
        let _restore = scopeguard::guard((), |()| {
            crate::cli::modern_ui::configure_output(0, false);
        });

        temp_env::with_var("NO_COLOR", Some("1"), || {
            crate::cli::modern_ui::configure_output(0, true);
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer.info("suppressed info").unwrap();
            renderer.success("suppressed success").unwrap();
            renderer.header("Suppressed", "header").unwrap();
            renderer.warning("kept warning").unwrap();
            renderer
                .card("Kept Card", &["kept row".to_string()])
                .unwrap();
            renderer.println("kept line").unwrap();

            let output = String::from_utf8(cursor.into_inner()).unwrap();
            assert!(!output.contains("suppressed info"), "{output:?}");
            assert!(!output.contains("suppressed success"), "{output:?}");
            assert!(!output.contains("Suppressed"), "{output:?}");
            assert!(output.contains("kept warning"), "{output:?}");
            assert!(output.contains("Kept Card"), "{output:?}");
            assert!(output.contains("kept row"), "{output:?}");
            assert!(output.contains("kept line"), "{output:?}");
        });

        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("always"))],
            || {
                crate::cli::modern_ui::configure_output(0, false);
                let mut cursor = Cursor::new(Vec::new());
                let mut renderer = Renderer::with_writer(&mut cursor);
                renderer.info("colored info").unwrap();
                renderer.success("colored ok").unwrap();
                let output = String::from_utf8(cursor.into_inner()).unwrap();
                assert!(output.contains('\u{1b}'), "{output:?}");
                assert!(console::strip_ansi_codes(&output).contains("ℹ colored info"));
                assert!(console::strip_ansi_codes(&output).contains("✓ colored ok"));
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn card_renders_bold_title_when_colors_enabled() {
        temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some("always"))], || {
            let mut cursor = Cursor::new(Vec::new());
            let mut renderer = Renderer::with_writer(&mut cursor);
            renderer
                .card("Colored Title", &["row".to_string()])
                .expect("colored card renders");
            let output = String::from_utf8(cursor.into_inner()).expect("UTF-8 output");
            assert!(
                output.contains("\u{1b}["),
                "expected ANSI style: {output:?}"
            );
            assert!(console::strip_ansi_codes(&output).contains("Colored Title"));
        });
    }
}
