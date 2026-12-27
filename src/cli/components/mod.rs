//! High-level UI components for the OMG CLI
//!
//! This module provides composite UI components that combine multiple
//! `Cmd` primitives for common patterns like loading states, error messages
//! with suggestions, and formatted lists.
//!
//! For basic output (success, error, info, etc.), use `Cmd` methods directly.
//! This module is for higher-level compositions that add semantic value.

use crate::cli::tea::{Cmd, StyledTextConfig, TextStyle};

/// High-level component builders for common UI patterns
///
/// Each method returns `Cmd<M>` where `M` is inferred from usage context.
/// Components work with any message type because they only produce output commands.
pub struct Components;

impl Components {
    /// Create a key-value list, optionally in a card
    ///
    /// With title: renders as a card.
    /// Without title: renders as plain lines.
    #[must_use]
    pub fn kv_list<M>(
        title: Option<impl Into<String>>,
        items: Vec<(impl Into<String>, impl Into<String>)>,
    ) -> Cmd<M> {
        let content: Vec<String> = items
            .into_iter()
            .map(|(k, v)| format!("{}: {}", k.into(), v.into()))
            .collect();

        if let Some(t) = title {
            Cmd::card(t.into(), content)
        } else {
            // For untitled KV lists, just print each line
            Cmd::batch(content.into_iter().map(Cmd::println))
        }
    }

    /// Create a status summary (KV list with "Status" title)
    #[must_use]
    pub fn status_summary<M>(items: Vec<(impl Into<String>, impl Into<String>)>) -> Cmd<M> {
        Self::kv_list(Some("Status"), items)
    }

    /// Create a card that keeps long lists readable while preserving the total.
    #[must_use]
    pub fn limited_card<M>(
        title: impl Into<String>,
        items: Vec<String>,
        visible_limit: usize,
    ) -> Cmd<M> {
        let omitted = items.len().saturating_sub(visible_limit);
        let mut visible: Vec<String> = items.into_iter().take(visible_limit).collect();
        if omitted > 0 {
            visible.push(format!("... and {omitted} more"));
        }
        Cmd::card(title, visible)
    }
}

impl Components {
    /// Loading message
    ///
    /// ```text
    ///
    /// ℹ Syncing repositories...
    ///
    /// ```
    #[must_use]
    pub fn loading<M>(message: impl Into<String>) -> Cmd<M> {
        Cmd::batch([Cmd::spacer(), Cmd::info(message.into()), Cmd::spacer()])
    }

    /// "No results found" message with muted styling
    #[must_use]
    pub fn no_results<M>(query: impl Into<String>) -> Cmd<M> {
        Cmd::batch([
            Cmd::spacer(),
            Cmd::styled_text(StyledTextConfig {
                text: format!("No results found for '{}'", query.into()),
                style: TextStyle::Muted,
            }),
            Cmd::spacer(),
        ])
    }

    /// "Already up to date" success message
    #[must_use]
    pub fn up_to_date<M>() -> Cmd<M> {
        Cmd::batch([
            Cmd::spacer(),
            Cmd::success("Everything is up to date!"),
            Cmd::spacer(),
        ])
    }

    /// Command completed successfully with checkmark
    #[must_use]
    pub fn complete<M>(message: impl Into<String>) -> Cmd<M> {
        Cmd::batch([Cmd::spacer(), Cmd::success(message.into()), Cmd::spacer()])
    }

    /// Error message with actionable suggestion
    ///
    /// Displays error followed by a suggestion line without polluting stdout
    /// with a leading spacer.
    #[must_use]
    pub fn error_with_suggestion<M>(
        error: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Cmd<M> {
        let prefix = if crate::cli::style::use_unicode() {
            "💡"
        } else {
            "Tip:"
        };
        Cmd::error(format!("{}\n{prefix} {}", error.into(), suggestion.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::tea::View;

    #[test]
    fn kv_list_with_title_is_a_card() {
        let cmd: Cmd<()> = Components::kv_list(Some("Info"), vec![("k", "v")]);
        match cmd {
            Cmd::View(View::Card(title, content)) => {
                assert_eq!(title, "Info");
                assert_eq!(content, vec!["k: v".to_string()]);
            }
            other => panic!("expected card, got {other:?}"),
        }
    }

    #[test]
    fn untitled_kv_list_produces_flat_batch() {
        let cmd: Cmd<()> = Components::kv_list(None::<&str>, vec![("a", "1"), ("b", "2")]);
        assert!(matches!(
            cmd,
            Cmd::Batch(ref cmds)
                if cmds.len() == 2
                    && matches!(&cmds[0], Cmd::View(View::PrintLn(line)) if line == "a: 1")
                    && matches!(&cmds[1], Cmd::View(View::PrintLn(line)) if line == "b: 2")
        ));
    }

    #[test]
    fn limited_card_reports_omitted_items() {
        let cmd: Cmd<()> = Components::limited_card(
            "Packages (4 total)",
            ["one", "two", "three", "four"].map(str::to_string).to_vec(),
            2,
        );
        match cmd {
            Cmd::View(View::Card(title, content)) => {
                assert_eq!(title, "Packages (4 total)");
                assert_eq!(content, ["one", "two", "... and 2 more"]);
            }
            other => panic!("expected card, got {other:?}"),
        }
    }

    #[test]
    fn loading_and_complete_do_not_embed_duplicate_status_icons() {
        let loading: Cmd<()> = Components::loading("Syncing repositories...");
        assert!(matches!(
            loading,
            Cmd::Batch(ref cmds)
                if cmds.len() == 3
                    && matches!(&cmds[0], Cmd::View(View::Spacer))
                    && matches!(&cmds[1], Cmd::View(View::Info(msg)) if msg == "Syncing repositories...")
                    && matches!(&cmds[2], Cmd::View(View::Spacer))
        ));

        let complete: Cmd<()> = Components::complete("Environment saved");
        assert!(matches!(
            complete,
            Cmd::Batch(ref cmds)
                if cmds.len() == 3
                    && matches!(&cmds[0], Cmd::View(View::Spacer))
                    && matches!(&cmds[1], Cmd::View(View::Success(msg)) if msg == "Environment saved")
                    && matches!(&cmds[2], Cmd::View(View::Spacer))
        ));
    }

    #[test]
    #[serial_test::serial]
    fn error_with_suggestion_omits_spacers_and_respects_unicode_setting() {
        temp_env::with_var("OMG_UNICODE", Some("1"), || {
            let cmd: Cmd<()> = Components::error_with_suggestion("missing file", "run omg init");
            assert!(matches!(
                cmd,
                Cmd::View(View::Error(ref msg)) if msg == "missing file\n💡 run omg init"
            ));
        });

        temp_env::with_var("OMG_UNICODE", Some("0"), || {
            let cmd: Cmd<()> = Components::error_with_suggestion("missing file", "run omg init");
            assert!(matches!(
                cmd,
                Cmd::View(View::Error(ref msg))
                    if msg == "missing file\nTip: run omg init" && !msg.contains('💡')
            ));
        });
    }
}
