//! TUI for OMG Package Manager
//!
//! Inspired by bottom, lazygit, and k9s - modern, beautiful, and functional.

use crate::cli::tui::app::{App, Tab};
use crate::core::format::format_bytes;
use crate::core::history::TransactionType;
use crate::package_managers::VersionDisplay;
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Gauge, List, ListItem, ListState, Paragraph, Row,
        Table, TableState, Tabs, Wrap,
    },
};
use std::borrow::Cow;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Strip terminal control characters and bidirectional overrides before text
/// enters ratatui's span renderer.
fn sanitize_control_chars(text: &str) -> Cow<'_, str> {
    if text
        .chars()
        .all(crate::cli::style::terminal_character_allowed)
    {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(crate::cli::style::sanitize_terminal_text(text))
    }
}

fn truncate_sanitized_width(sanitized_text: &str, max_width: usize) -> Cow<'static, str> {
    if max_width == 0 {
        // Nothing fits, and the ellipsis alone would already exceed the
        // budget; an empty cell is the only honest rendering.
        return Cow::Borrowed("");
    }
    // Reserve one column for the ellipsis.
    let budget = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in sanitized_text.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('\u{2026}');
    Cow::Owned(out)
}

/// Truncate `text` to at most `max_width` display columns (wide glyphs count
/// as 2), appending an ellipsis when truncation occurs.
#[must_use]
fn truncate_width(text: &str, max_width: usize) -> Cow<'_, str> {
    let sanitized = sanitize_control_chars(text);
    if sanitized.width() <= max_width {
        return sanitized;
    }
    truncate_sanitized_width(&sanitized, max_width)
}

/// Right-pad/truncate `text` to exactly `min_width` display columns.
#[must_use]
fn pad_display_width(text: &str, min_width: usize) -> Cow<'_, str> {
    let sanitized = sanitize_control_chars(text);
    let width = sanitized.width();
    match width.cmp(&min_width) {
        std::cmp::Ordering::Less => {
            Cow::Owned(format!("{}{}", sanitized, " ".repeat(min_width - width)))
        }
        std::cmp::Ordering::Equal => sanitized,
        std::cmp::Ordering::Greater => truncate_sanitized_width(&sanitized, min_width),
    }
}

// Modern color palette (inspired by Catppuccin/Tokyo Night)
mod colors {
    use ratatui::style::Color;

    pub const BG_DARK: Color = Color::Rgb(26, 27, 38);
    pub const BG_MEDIUM: Color = Color::Rgb(36, 40, 59);
    pub const BG_LIGHT: Color = Color::Rgb(52, 59, 88);
    pub const BG_HIGHLIGHT: Color = Color::Rgb(41, 46, 66);

    pub const FG_PRIMARY: Color = Color::Rgb(192, 202, 245);
    pub const FG_SECONDARY: Color = Color::Rgb(130, 139, 184);
    pub const FG_MUTED: Color = Color::Rgb(86, 95, 137);

    pub const ACCENT_BLUE: Color = Color::Rgb(122, 162, 247);
    pub const ACCENT_CYAN: Color = Color::Rgb(125, 207, 255);
    pub const ACCENT_GREEN: Color = Color::Rgb(158, 206, 106);
    pub const ACCENT_YELLOW: Color = Color::Rgb(224, 175, 104);
    pub const ACCENT_ORANGE: Color = Color::Rgb(255, 158, 100);
    pub const ACCENT_RED: Color = Color::Rgb(247, 118, 142);
    pub const ACCENT_MAGENTA: Color = Color::Rgb(187, 154, 247);

    pub const BORDER_NORMAL: Color = Color::Rgb(61, 66, 91);
}

/// Accent color for a transaction kind. Shared by the dashboard activity
/// feed and the full Activity log so they stay visually consistent.
fn transaction_color(t: TransactionType) -> ratatui::style::Color {
    match t {
        TransactionType::Install => colors::ACCENT_GREEN,
        TransactionType::Remove => colors::ACCENT_RED,
        TransactionType::Update => colors::ACCENT_YELLOW,
        TransactionType::Sync => colors::ACCENT_CYAN,
    }
}

/// Icon glyph for a transaction kind. Exhaustive over the enum, so adding a
/// variant forces a decision here instead of silently hitting a
/// string-compare fallback arm that could never fire (`Display` only emits
/// these exact strings).
fn transaction_icon(t: TransactionType) -> &'static str {
    match t {
        TransactionType::Install => "+",
        TransactionType::Remove => "-",
        TransactionType::Update => "↑",
        TransactionType::Sync => "↻",
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    // Fill background
    let bg_block = Block::default().style(Style::default().bg(colors::BG_DARK));
    f.render_widget(bg_block, f.area());

    // Main layout with header, body, and footer
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header with tabs
            Constraint::Min(0),    // Body
            Constraint::Length(2), // Status bar
        ])
        .split(f.area());

    let (Some(header), Some(body), Some(footer)) =
        (main_chunks.first(), main_chunks.get(1), main_chunks.get(2))
    else {
        return;
    };
    let (header, body, footer) = (*header, *body, *footer);

    draw_header(f, header, app);

    match app.current_tab {
        Tab::Dashboard => draw_dashboard(f, body, app),
        Tab::Packages => draw_packages(f, body, app),
        Tab::Runtimes => draw_runtimes(f, body, app),
        Tab::Security => draw_security(f, body, app),
        Tab::Activity => draw_activity(f, body, app),
        Tab::Team => draw_team(f, body, app),
    }

    draw_status_bar(f, footer, app);

    // Draw popup if active
    if app.pending_confirmation.is_some() {
        draw_popup(f, app);
    }
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(12), // Logo
            Constraint::Min(0),     // Tabs
            Constraint::Length(20), // Status indicators
        ])
        .split(area);

    let (Some(logo_area), Some(tabs_area), Some(status_area)) = (
        header_chunks.first(),
        header_chunks.get(1),
        header_chunks.get(2),
    ) else {
        return;
    };

    // Logo
    let logo = Paragraph::new(Line::from(vec![
        Span::styled(" ", Style::default()),
        Span::styled(
            "◆",
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " OMG",
            Style::default()
                .fg(colors::FG_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .style(Style::default().bg(colors::BG_MEDIUM))
    .alignment(Alignment::Center)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(colors::BORDER_NORMAL)),
    );
    f.render_widget(logo, *logo_area);

    // Tabs
    let tab_titles = vec![
        "Dashboard",
        "Packages",
        "Runtimes",
        "Security",
        "Activity",
        "Team",
    ];
    let tabs = Tabs::new(tab_titles)
        .select(app.current_tab as usize)
        .style(Style::default().fg(colors::FG_MUTED))
        .highlight_style(
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(
            " │ ",
            Style::default().fg(colors::BORDER_NORMAL),
        ))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(colors::BORDER_NORMAL))
                .style(Style::default().bg(colors::BG_MEDIUM)),
        );
    f.render_widget(tabs, *tabs_area);

    // Status indicators
    let status = Paragraph::new(Line::from(vec![
        if app.daemon_connected {
            Span::styled("● ", Style::default().fg(colors::ACCENT_GREEN))
        } else {
            Span::styled("● ", Style::default().fg(colors::ACCENT_RED))
        },
        Span::styled(
            format!("v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(colors::FG_MUTED),
        ),
    ]))
    .alignment(Alignment::Right)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(colors::BORDER_NORMAL))
            .style(Style::default().bg(colors::BG_MEDIUM)),
    );
    f.render_widget(status, *status_area);
}

fn draw_dashboard(f: &mut Frame, area: Rect, app: &App) {
    // Two-column layout for dashboard
    let main_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let (Some(left), Some(right)) = (main_chunks.first(), main_chunks.get(1)) else {
        return;
    };

    // Left side: System stats and metrics
    let left_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),  // System health cards
            Constraint::Length(10), // CPU/Memory gauges
            Constraint::Min(0),     // Network & Disk
        ])
        .split(*left);

    let (Some(l0), Some(l1), Some(l2)) =
        (left_chunks.first(), left_chunks.get(1), left_chunks.get(2))
    else {
        return;
    };

    draw_health_cards(f, *l0, app);
    draw_system_gauges(f, *l1, app);
    draw_system_info(f, *l2, app);

    // Right side: Usage stats, quick actions and activity
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),  // Usage stats
            Constraint::Min(0),     // Quick actions
            Constraint::Length(10), // Recent activity
        ])
        .split(*right);

    let (Some(r0), Some(r1), Some(r2)) = (
        right_chunks.first(),
        right_chunks.get(1),
        right_chunks.get(2),
    ) else {
        return;
    };

    draw_usage_stats(f, *r0, app);
    draw_quick_actions(f, *r1, app);
    draw_recent_activity(f, *r2, app);
}

fn draw_usage_stats(f: &mut Frame, area: Rect, app: &App) {
    let stats = &app.usage_stats;

    let usage_lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("  Time Saved: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                stats.time_saved_human(),
                Style::default()
                    .fg(colors::ACCENT_GREEN)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Commands: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                stats.total_commands.to_string(),
                Style::default().fg(colors::ACCENT_CYAN),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Today: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                stats.queries_today.to_string(),
                Style::default().fg(colors::ACCENT_BLUE),
            ),
            Span::styled(" │ Month: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                stats.queries_this_month.to_string(),
                Style::default().fg(colors::ACCENT_BLUE),
            ),
        ]),
    ];

    let usage_widget = Paragraph::new(usage_lines)
        .block(styled_block("Usage Stats"))
        .style(Style::default().bg(colors::BG_MEDIUM));
    f.render_widget(usage_widget, area);
}

// The returned block owns its title (formatted into a `String`), so it does
// not actually borrow `title`; returning `Block<'static>` lets this compose
// with other owned widget constructors below. C-MUSTUSE:
// https://rust-lang.github.io/api-guidelines/checklist.html#c-mustuse
#[must_use]
fn styled_block(title: &str) -> Block<'static> {
    Block::default()
        .title(format!(" {title} "))
        .title_style(
            Style::default()
                .fg(colors::FG_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(colors::BORDER_NORMAL))
        .style(Style::default().bg(colors::BG_MEDIUM))
}

/// Builds one dashboard stat card: a bold icon+value line followed by a
/// muted caption, centered inside a [`styled_block`] panel.
#[must_use]
fn stat_card<'a>(
    title: &'a str,
    icon: &'a str,
    icon_color: ratatui::style::Color,
    value: impl Into<Cow<'a, str>>,
    value_color: ratatui::style::Color,
    caption: &'a str,
) -> Paragraph<'a> {
    Paragraph::new(vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(format!("{icon} "), Style::default().fg(icon_color)),
            Span::styled(
                value.into(),
                Style::default()
                    .fg(value_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(caption, Style::default().fg(colors::FG_MUTED))),
    ])
    .alignment(Alignment::Center)
    .block(styled_block(title))
}

fn draw_health_cards(f: &mut Frame, area: Rect, app: &App) {
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(area);

    let total_packages = app.get_total_packages();
    let updates = app.get_updates_available();
    let orphans = app.get_orphan_packages();
    let vulns = app.get_security_findings_summary();
    let status_available = app.status.is_some();
    let count_label = |count: usize| {
        if status_available {
            Cow::Owned(count.to_string())
        } else {
            Cow::Borrowed("—")
        }
    };

    // Packages card
    if let Some(c) = cards.first() {
        f.render_widget(
            stat_card(
                "Inventory",
                "󰏗",
                colors::ACCENT_BLUE,
                count_label(total_packages),
                colors::FG_PRIMARY,
                "System Packages",
            ),
            *c,
        );
    }

    // Updates card
    if let Some(c) = cards.get(1) {
        let (icon, color, caption) = match (status_available, updates) {
            (false, _) => ("󰚰", colors::FG_MUTED, "Updates unknown"),
            (true, 0) => ("󰄬", colors::ACCENT_GREEN, "System Up-to-date"),
            (true, _) => ("󰚰", colors::ACCENT_YELLOW, "Updates Available"),
        };
        f.render_widget(
            stat_card(
                "Maintainability",
                icon,
                color,
                count_label(updates),
                color,
                caption,
            ),
            *c,
        );
    }

    // Orphans card
    if let Some(c) = cards.get(2) {
        let (icon, color) = match (status_available, orphans) {
            (false, _) => ("󰃤", colors::FG_MUTED),
            (true, 0) => ("󰄬", colors::ACCENT_GREEN),
            (true, _) => ("󰃤", colors::ACCENT_ORANGE),
        };
        f.render_widget(
            stat_card(
                "Hygiene",
                icon,
                color,
                count_label(orphans),
                color,
                "Orphan Packages",
            ),
            *c,
        );
    }

    // Security card
    if let Some(c) = cards.get(3) {
        let (color, status_icon, label, caption) = match vulns {
            Some((0, 0)) => (
                colors::ACCENT_GREEN,
                "󰒃",
                Cow::Borrowed("No matches"),
                Cow::Borrowed("Reported coverage"),
            ),
            Some((count, unknown)) => (
                if count > 0 {
                    colors::ACCENT_RED
                } else {
                    colors::ACCENT_YELLOW
                },
                "󰀦",
                Cow::Owned(format!("{count} findings")),
                if unknown > 0 {
                    Cow::Owned(format!("{unknown} unassessed"))
                } else {
                    Cow::Borrowed("Reported coverage")
                },
            ),
            None => (
                colors::FG_MUTED,
                "󰀦",
                Cow::Borrowed("Unreported"),
                Cow::Borrowed("Advisory coverage"),
            ),
        };
        f.render_widget(
            stat_card("Security", status_icon, color, label, color, &caption),
            *c,
        );
    }
}

/// Renders a labeled utilization gauge whose fill escalates from green
/// through yellow to red at the given thresholds. Percentages outside
/// `[0, 100]` are clamped so bad sensor readings cannot corrupt rendering.
#[must_use]
fn utilization_gauge(title: &str, percent: f32, warn_at: f32, critical_at: f32) -> Gauge<'static> {
    let clamped = percent.clamp(0.0, 100.0);
    let color = if clamped <= warn_at {
        colors::ACCENT_GREEN
    } else if clamped <= critical_at {
        colors::ACCENT_YELLOW
    } else {
        colors::ACCENT_RED
    };

    Gauge::default()
        .block(styled_block(title))
        .gauge_style(Style::default().fg(color).bg(colors::BG_LIGHT))
        .percent(clamped as u16)
        // The label shows the true reading; only the fill is clamped.
        .label(format!("{percent:.1}%"))
}

fn draw_system_gauges(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let (Some(cpu_area), Some(mem_area)) = (chunks.first(), chunks.get(1)) else {
        return;
    };

    f.render_widget(
        utilization_gauge("CPU", app.system_metrics.cpu_usage, 50.0, 80.0),
        *cpu_area,
    );
    f.render_widget(
        utilization_gauge("Memory", app.system_metrics.memory_usage, 60.0, 85.0),
        *mem_area,
    );
}

fn draw_system_info(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let (Some(disk_area), Some(net_area)) = (chunks.first(), chunks.get(1)) else {
        return;
    };

    // Disk info (`disk_usage` and `disk_free` are sampled in KiB)
    let disk_used_bytes = app.system_metrics.disk_usage.saturating_mul(1024);
    let disk_free_bytes = app.system_metrics.disk_free.saturating_mul(1024);
    let disk_total = app
        .system_metrics
        .disk_usage
        .saturating_add(app.system_metrics.disk_free);
    let disk_percent = app
        .system_metrics
        .disk_usage
        .saturating_mul(100)
        .checked_div(disk_total)
        .unwrap_or(0) as u16;

    let disk_lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("Used: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                format_bytes(disk_used_bytes),
                Style::default()
                    .fg(colors::ACCENT_BLUE)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Free: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                format_bytes(disk_free_bytes),
                Style::default().fg(colors::ACCENT_GREEN),
            ),
        ]),
        Line::from(vec![
            Span::styled("Usage: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                format!("{disk_percent}%"),
                Style::default().fg(if disk_percent > 90 {
                    colors::ACCENT_RED
                } else {
                    colors::FG_PRIMARY
                }),
            ),
        ]),
    ];

    let disk_widget = Paragraph::new(disk_lines).block(styled_block("Disk"));
    f.render_widget(disk_widget, *disk_area);

    // Network info
    let net_lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("↓ RX: ", Style::default().fg(colors::ACCENT_GREEN)),
            Span::styled(
                format_bytes(app.system_metrics.network_rx),
                Style::default().fg(colors::FG_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("↑ TX: ", Style::default().fg(colors::ACCENT_BLUE)),
            Span::styled(
                format_bytes(app.system_metrics.network_tx),
                Style::default().fg(colors::FG_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Daemon: ", Style::default().fg(colors::FG_MUTED)),
            if app.daemon_connected {
                Span::styled("Connected", Style::default().fg(colors::ACCENT_GREEN))
            } else {
                Span::styled("Offline", Style::default().fg(colors::ACCENT_RED))
            },
        ]),
    ];

    let net_widget = Paragraph::new(net_lines).block(styled_block("Network"));
    f.render_widget(net_widget, *net_area);
}

fn draw_quick_actions(f: &mut Frame, area: Rect, app: &App) {
    let updates = app.get_updates_available();
    let orphans = app.get_orphan_packages();

    let actions = vec![
        ListItem::new(Line::from(vec![
            Span::styled(
                " u ",
                Style::default()
                    .bg(colors::BG_LIGHT)
                    .fg(colors::ACCENT_YELLOW),
            ),
            Span::styled(" Update System", Style::default().fg(colors::FG_PRIMARY)),
            if app.status.is_none() {
                Span::raw("")
            } else if updates > 0 {
                Span::styled(
                    format!(" ({updates})"),
                    Style::default()
                        .fg(colors::ACCENT_YELLOW)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(" ✓", Style::default().fg(colors::ACCENT_GREEN))
            },
        ])),
        ListItem::new(Line::from(vec![
            Span::styled(
                " 2 ",
                Style::default()
                    .bg(colors::BG_LIGHT)
                    .fg(colors::ACCENT_CYAN),
            ),
            Span::styled(" Search Packages", Style::default().fg(colors::FG_PRIMARY)),
        ])),
        ListItem::new(Line::from(vec![
            Span::styled(
                " c ",
                Style::default()
                    .bg(colors::BG_LIGHT)
                    .fg(colors::ACCENT_MAGENTA),
            ),
            Span::styled(" Clean Cache", Style::default().fg(colors::FG_PRIMARY)),
        ])),
        ListItem::new(Line::from(vec![
            Span::styled(
                " o ",
                Style::default()
                    .bg(colors::BG_LIGHT)
                    .fg(colors::ACCENT_ORANGE),
            ),
            Span::styled(" Remove Orphans", Style::default().fg(colors::FG_PRIMARY)),
            if app.status.is_none() {
                Span::raw("")
            } else if orphans > 0 {
                Span::styled(
                    format!(" ({orphans})"),
                    Style::default().fg(colors::ACCENT_ORANGE),
                )
            } else {
                Span::styled(" ✓", Style::default().fg(colors::ACCENT_GREEN))
            },
        ])),
        ListItem::new(Line::from(vec![
            Span::styled(
                " r ",
                Style::default()
                    .bg(colors::BG_LIGHT)
                    .fg(colors::ACCENT_BLUE),
            ),
            Span::styled(" Refresh", Style::default().fg(colors::FG_PRIMARY)),
        ])),
    ];

    let actions_list = List::new(actions)
        .block(styled_block("Quick Actions"))
        .style(Style::default().bg(colors::BG_MEDIUM));

    f.render_widget(actions_list, area);
}

fn draw_recent_activity(f: &mut Frame, area: Rect, app: &App) {
    let items: Vec<ListItem> = app
        .history
        .iter()
        .take(5)
        .map(|t| {
            let time = t.timestamp.strftime("%H:%M").to_string();
            let type_color = transaction_color(t.transaction_type);

            ListItem::new(Line::from(vec![
                Span::styled(format!("{time} "), Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    format!("{} ", transaction_icon(t.transaction_type)),
                    Style::default().fg(type_color),
                ),
                Span::styled(
                    t.transaction_type.to_string(),
                    Style::default().fg(type_color).add_modifier(Modifier::BOLD),
                ),
                if t.success {
                    Span::styled(" ✓", Style::default().fg(colors::ACCENT_GREEN))
                } else {
                    Span::styled(" ✗", Style::default().fg(colors::ACCENT_RED))
                },
            ]))
        })
        .collect();

    let activity_list = if items.is_empty() {
        let (message, color) = if let Some(error) = &app.history_error {
            (sanitize_control_chars(error), colors::ACCENT_RED)
        } else if app.history_loaded {
            (Cow::Borrowed("No recent activity"), colors::FG_MUTED)
        } else {
            (
                Cow::Borrowed("Package history unavailable"),
                colors::FG_MUTED,
            )
        };
        List::new(vec![ListItem::new(Line::from(Span::styled(
            message,
            Style::default().fg(color),
        )))])
    } else {
        List::new(items)
    }
    .block(styled_block("Recent"))
    .style(Style::default().bg(colors::BG_MEDIUM));

    f.render_widget(activity_list, area);
}

fn draw_packages(f: &mut Frame, area: Rect, app: &App) {
    const HEADER_HEIGHT: u16 = 1;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Search bar
            Constraint::Min(0),    // Package list
        ])
        .split(area);

    let (Some(search_area), Some(list_area)) = (chunks.first(), chunks.get(1)) else {
        return;
    };

    // Search bar with modern styling
    let sanitized_query = sanitize_control_chars(&app.search_query);
    let search_text = if app.search_mode {
        format!("  {sanitized_query}▏")
    } else if sanitized_query.is_empty() {
        "  Type / to search packages...".to_string()
    } else {
        format!("  {sanitized_query}")
    };

    let search_bar = Paragraph::new(Line::from(vec![Span::styled(
        search_text,
        Style::default().fg(if app.search_mode {
            colors::FG_PRIMARY
        } else {
            colors::FG_MUTED
        }),
    )]))
    .block(
        Block::default()
            .title(" Search ")
            .title_style(Style::default().fg(colors::FG_PRIMARY))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(if app.search_mode {
                colors::ACCENT_CYAN
            } else {
                colors::BORDER_NORMAL
            }))
            .style(Style::default().bg(colors::BG_MEDIUM)),
    );
    f.render_widget(search_bar, *search_area);

    if let Some(error) = &app.search_error {
        let error_panel = Paragraph::new(Line::from(Span::styled(
            format!(" Search failed: {error}"),
            Style::default().fg(colors::ACCENT_RED),
        )))
        .wrap(Wrap { trim: true })
        .block(styled_block("Packages"))
        .style(Style::default().bg(colors::BG_MEDIUM));
        f.render_widget(error_panel, *list_area);
        return;
    }

    let block = styled_block("Packages");
    // Each package occupies one line. Build cells only for the rows the table can display.
    let visible_rows = usize::from(block.inner(*list_area).height.saturating_sub(HEADER_HEIGHT));
    let selected = app
        .selected_index
        .min(app.search_results.len().saturating_sub(1));
    let start = (selected + 1).saturating_sub(visible_rows);
    let visible_selection = selected.checked_sub(start);
    let rows = app
        .search_results
        .iter()
        .skip(start)
        .take(visible_rows)
        .enumerate()
        .map(|(i, pkg)| {
            let is_selected = visible_selection == Some(i);
            let base_style = if is_selected {
                Style::default().bg(colors::BG_HIGHLIGHT)
            } else {
                Style::default()
            };

            let source_color = if pkg.repo.eq_ignore_ascii_case("aur") {
                colors::ACCENT_MAGENTA
            } else {
                colors::ACCENT_BLUE
            };

            Row::new(vec![
                Cell::from(Span::styled(
                    pkg.name.as_str(),
                    base_style
                        .fg(colors::FG_PRIMARY)
                        .add_modifier(if is_selected {
                            Modifier::BOLD
                        } else {
                            Modifier::empty()
                        }),
                )),
                Cell::from(Span::styled(
                    sanitize_control_chars(&pkg.version.version_string()).into_owned(),
                    base_style.fg(colors::ACCENT_GREEN),
                )),
                Cell::from(Span::styled(
                    sanitize_control_chars(&pkg.repo),
                    base_style.fg(source_color),
                )),
                Cell::from(Span::styled(
                    truncate_width(&pkg.description, 50),
                    base_style.fg(colors::FG_MUTED),
                )),
            ])
            .style(base_style)
        });

    let header = Row::new(vec![
        Cell::from(Span::styled(
            "Name",
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Version",
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Source",
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Description",
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
    ])
    .height(HEADER_HEIGHT)
    .style(Style::default().bg(colors::BG_LIGHT));

    let table = Table::new(
        rows,
        [
            Constraint::Min(25),
            Constraint::Length(15),
            Constraint::Length(12),
            Constraint::Min(30),
        ],
    )
    .header(header)
    .block(block);

    let mut state = TableState::default().with_selected(visible_selection);
    f.render_stateful_widget(table, *list_area, &mut state);
}

fn draw_runtimes(f: &mut Frame, area: Rect, app: &App) {
    let items: Vec<ListItem> = app
        .get_runtime_versions()
        .iter()
        .map(|(name, version)| {
            ListItem::new(Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(colors::ACCENT_CYAN)),
                Span::styled(
                    pad_display_width(name, 12),
                    Style::default()
                        .fg(colors::FG_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    pad_display_width(version, 15),
                    Style::default().fg(colors::ACCENT_GREEN),
                ),
                Span::styled("● Active", Style::default().fg(colors::ACCENT_GREEN)),
            ]))
        })
        .collect();

    let runtime_list = if items.is_empty() {
        List::new(vec![ListItem::new(Line::from(Span::styled(
            "No runtimes detected. Use 'omg use <runtime> <version>' to install.",
            Style::default().fg(colors::FG_MUTED),
        )))])
    } else {
        List::new(items)
    }
    .block(styled_block("Runtimes"))
    .style(Style::default().bg(colors::BG_MEDIUM));

    f.render_widget(runtime_list, area);
}

fn draw_security(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let (Some(left), Some(right)) = (chunks.first(), chunks.get(1)) else {
        return;
    };

    let summary = app.get_security_findings_summary();
    let vulnerabilities = summary.map(|(findings, _)| findings);
    let (status_color, status_icon, status_text) = match summary {
        Some((_, unknown)) if unknown > 0 => (colors::ACCENT_YELLOW, "󰀦", "PARTIAL COVERAGE"),
        Some((0, 0)) => (colors::ACCENT_GREEN, "󰒃", "NO REPORTED MATCHES"),
        Some(_) => (colors::ACCENT_RED, "󰀦", "FINDINGS"),
        None => (colors::FG_MUTED, "󰀦", "UNREPORTED"),
    };

    // Security Overview
    let mut security_lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!(" {status_icon} "),
                Style::default().fg(status_color),
            ),
            Span::styled("Status: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                status_text,
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("   Findings: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                match vulnerabilities {
                    Some(count) => count.to_string(),
                    None => "n/a".to_string(),
                },
                Style::default()
                    .fg(match vulnerabilities {
                        Some(0) | None => colors::FG_MUTED,
                        Some(_) => colors::ACCENT_RED,
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("   Unassessed: ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                summary.map_or_else(|| "n/a".to_owned(), |(_, count)| count.to_string()),
                Style::default().fg(status_color),
            ),
        ]),
    ];
    match &app.security_policy {
        Some(Ok(policy)) => {
            security_lines.push(Line::from(Span::styled(
                "   Configured policy snapshot:",
                Style::default()
                    .fg(colors::FG_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )));
            for (label, value) in [
                ("Min Grade", policy.minimum_grade.to_string()),
                (
                    "AUR",
                    if policy.allow_aur {
                        "Allowed"
                    } else {
                        "Disabled"
                    }
                    .to_owned(),
                ),
                (
                    "PGP",
                    if policy.require_pgp {
                        "Required"
                    } else {
                        "Not required"
                    }
                    .to_owned(),
                ),
                (
                    "Advisories",
                    match policy.advisory_requirement {
                        crate::core::security::policy::AdvisoryRequirement::Optional => "Optional",
                        crate::core::security::policy::AdvisoryRequirement::Review => {
                            "Review required"
                        }
                        crate::core::security::policy::AdvisoryRequirement::FreshSnapshot => {
                            "Fresh snapshot required"
                        }
                    }
                    .to_owned(),
                ),
            ] {
                security_lines.push(Line::from(vec![
                    Span::styled(
                        format!("   {label}: "),
                        Style::default().fg(colors::FG_MUTED),
                    ),
                    Span::styled(value, Style::default().fg(colors::ACCENT_YELLOW)),
                ]));
            }
        }
        Some(Err(error)) => {
            security_lines.push(Line::from(Span::styled(
                "   Policy unavailable",
                Style::default().fg(colors::ACCENT_RED),
            )));
            security_lines.push(Line::from(format!(
                "   {}",
                truncate_width(
                    &error.to_string(),
                    usize::from(left.width.saturating_sub(6))
                )
            )));
        }
        None => security_lines.push(Line::from("   Policy not loaded")),
    }

    let security_widget = Paragraph::new(security_lines)
        .block(styled_block("Security Status"))
        .style(Style::default().bg(colors::BG_MEDIUM));
    f.render_widget(security_widget, *left);

    // Actions panel
    let action_lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " a ",
                Style::default().bg(colors::BG_LIGHT).fg(colors::ACCENT_RED),
            ),
            Span::styled(
                " Run Security Audit",
                Style::default().fg(colors::FG_PRIMARY),
            ),
        ]),
        Line::from(""),
        Line::from(""),
        Line::from(Span::styled(
            "Press 'a' to scan for vulnerabilities",
            Style::default().fg(colors::FG_MUTED),
        )),
    ];

    let actions_widget = Paragraph::new(action_lines)
        .block(styled_block("Actions"))
        .style(Style::default().bg(colors::BG_MEDIUM));
    f.render_widget(actions_widget, *right);
}

fn draw_activity(f: &mut Frame, area: Rect, app: &App) {
    let items: Vec<ListItem> = app
        .activity_entries()
        .iter()
        .enumerate()
        .map(|(index, t)| {
            let time = t.timestamp.strftime("%H:%M:%S").to_string();
            let type_color = transaction_color(t.transaction_type);

            let header = Line::from(vec![
                Span::styled(format!(" {time} "), Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    format!("{} ", transaction_icon(t.transaction_type)),
                    Style::default().fg(type_color),
                ),
                Span::styled(
                    format!("{:<8}", t.transaction_type.to_string()),
                    Style::default().fg(type_color).add_modifier(Modifier::BOLD),
                ),
                if t.success {
                    Span::styled(" ✓", Style::default().fg(colors::ACCENT_GREEN))
                } else {
                    Span::styled(" ✗", Style::default().fg(colors::ACCENT_RED))
                },
            ]);

            let mut changes = String::new();
            for (j, c) in t.changes.iter().enumerate() {
                if j > 3 {
                    changes.push_str(", ...");
                    break;
                }
                if j > 0 {
                    changes.push_str(", ");
                }
                changes.push_str(&sanitize_control_chars(&c.display_name()));
            }

            let style = if index == app.selected_index {
                Style::default().bg(colors::BG_HIGHLIGHT)
            } else {
                Style::default()
            };
            ListItem::new(vec![
                header,
                Line::from(Span::styled(
                    format!("    {changes}"),
                    Style::default().fg(colors::FG_SECONDARY),
                )),
            ])
            .style(style)
        })
        .collect();

    let activity_list = if items.is_empty() {
        let (message, color) = if let Some(error) = &app.history_error {
            (sanitize_control_chars(error), colors::ACCENT_RED)
        } else if app.history_loaded {
            (Cow::Borrowed("No activity recorded yet"), colors::FG_MUTED)
        } else {
            (
                Cow::Borrowed("Package history unavailable"),
                colors::FG_MUTED,
            )
        };
        List::new(vec![ListItem::new(Line::from(Span::styled(
            message,
            Style::default().fg(color),
        )))])
    } else {
        List::new(items)
    }
    .block(styled_block("Activity Log"))
    .style(Style::default().bg(colors::BG_MEDIUM));

    let mut state = ListState::default().with_selected(Some(app.selected_index));
    f.render_stateful_widget(activity_list, area, &mut state);
}

fn draw_team(f: &mut Frame, area: Rect, app: &App) {
    if let Some(status) = &app.team_status {
        let has_members = !status.members.is_empty();
        let has_baseline = !status.lock_hash.is_empty();
        let all_in_sync =
            has_members && has_baseline && status.in_sync_count() == status.members.len();
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
            .split(area);

        let (Some(left), Some(right)) = (chunks.first(), chunks.get(1)) else {
            return;
        };

        // Team Info
        let info_lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled("  Team: ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    sanitize_control_chars(&status.config.name),
                    Style::default()
                        .fg(colors::ACCENT_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  ID: ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    sanitize_control_chars(&status.config.team_id),
                    Style::default().fg(colors::FG_PRIMARY),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Remote: ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    sanitize_control_chars(status.config.remote_url.as_deref().unwrap_or("None")),
                    Style::default().fg(colors::ACCENT_BLUE),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Lock Hash: ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    // Boundary-safe: never panic on short or multibyte hashes.
                    {
                        let sanitized = sanitize_control_chars(&status.lock_hash);
                        if sanitized.is_empty() {
                            "none".to_string()
                        } else {
                            sanitized.chars().take(8).collect::<String>()
                        }
                    },
                    Style::default().fg(colors::FG_PRIMARY),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Status: ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    if !has_members {
                        "No Members Reported"
                    } else if !has_baseline {
                        "Activity Only (No Baseline)"
                    } else if all_in_sync {
                        "All Systems Operational"
                    } else {
                        "Drift Detected"
                    },
                    Style::default().fg(if all_in_sync {
                        colors::ACCENT_GREEN
                    } else if !has_members || !has_baseline {
                        colors::FG_MUTED
                    } else {
                        colors::ACCENT_YELLOW
                    }),
                ),
            ]),
        ];

        let info_widget = Paragraph::new(info_lines)
            .block(styled_block("Team Info"))
            .style(Style::default().bg(colors::BG_MEDIUM));
        f.render_widget(info_widget, *left);

        // Members List
        let rows: Vec<Row> = status
            .members
            .iter()
            .map(|member| {
                let status_color = if member.in_sync {
                    colors::ACCENT_GREEN
                } else {
                    colors::ACCENT_YELLOW
                };
                let member_status = if member.in_sync {
                    "Synced"
                } else {
                    member.drift_summary.as_deref().unwrap_or_default()
                };
                let member_status = sanitize_control_chars(member_status);

                Row::new(vec![
                    Cell::from(Span::styled(
                        if member.in_sync { "✓" } else { "⚠" },
                        Style::default().fg(status_color),
                    )),
                    Cell::from(Span::styled(
                        sanitize_control_chars(&member.name),
                        Style::default()
                            .fg(colors::FG_PRIMARY)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Cell::from(Span::styled(
                        sanitize_control_chars(&member.id),
                        Style::default().fg(colors::FG_MUTED),
                    )),
                    Cell::from(Span::styled(
                        member_status,
                        Style::default().fg(status_color),
                    )),
                ])
                .style(Style::default().bg(colors::BG_MEDIUM))
            })
            .collect();

        let header = Row::new(vec![
            Cell::from(""),
            Cell::from(Span::styled(
                "Name",
                Style::default()
                    .fg(colors::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            )),
            Cell::from(Span::styled(
                "ID",
                Style::default()
                    .fg(colors::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            )),
            Cell::from(Span::styled(
                "Status",
                Style::default()
                    .fg(colors::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            )),
        ])
        .style(Style::default().bg(colors::BG_LIGHT));

        let table = Table::new(
            rows,
            [
                Constraint::Length(3),
                Constraint::Percentage(30),
                Constraint::Percentage(20),
                Constraint::Percentage(40),
            ],
        )
        .header(header)
        .block(styled_block("Members"));

        f.render_widget(table, *right);
    } else {
        // No team workspace
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Not in a team workspace",
                Style::default()
                    .fg(colors::ACCENT_RED)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("Run ", Style::default().fg(colors::FG_MUTED)),
                Span::styled(
                    "omg team init <team-id>",
                    Style::default().fg(colors::ACCENT_CYAN),
                ),
                Span::styled(" to get started.", Style::default().fg(colors::FG_MUTED)),
            ]),
        ];

        let widget = Paragraph::new(lines)
            .alignment(Alignment::Center)
            .block(styled_block("Team Dashboard"))
            .style(Style::default().bg(colors::BG_MEDIUM));
        f.render_widget(widget, area);
    }
}

fn draw_status_bar(f: &mut Frame, area: Rect, app: &App) {
    // Key hints based on current tab
    let hints: &[(&str, &str)] = match app.current_tab {
        Tab::Dashboard => &[
            ("q", "Quit"),
            ("u", "Update"),
            ("c", "Clean"),
            ("o", "Orphans"),
            ("r", "Refresh"),
            ("1-6", "Tabs"),
        ],
        Tab::Packages => &[
            ("q", "Quit"),
            ("/", "Search"),
            ("↑↓", "Navigate"),
            ("Enter", "Install"),
            ("Esc", "Cancel search"),
        ],
        Tab::Runtimes | Tab::Activity | Tab::Team => &[("q", "Quit"), ("r", "Refresh")],
        Tab::Security => &[("q", "Quit"), ("a", "Audit")],
    };

    let mut spans = vec![Span::styled(" ", Style::default())];
    let status = match (&app.action_error, &app.action_summary) {
        (Some(error), _) => Some((error, colors::ACCENT_RED)),
        (_, Some(summary)) => Some((summary, colors::ACCENT_CYAN)),
        _ => None,
    };
    if let Some((message, color)) = status {
        spans.push(Span::styled(
            format!("{} ", sanitize_control_chars(message)),
            Style::default().fg(color),
        ));
        spans.push(Span::styled(
            "│ ",
            Style::default().fg(colors::BORDER_NORMAL),
        ));
    }
    for (i, (key, action)) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(
                " │ ",
                Style::default().fg(colors::BORDER_NORMAL),
            ));
        }
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default()
                .bg(colors::BG_LIGHT)
                .fg(colors::ACCENT_CYAN),
        ));
        spans.push(Span::styled(
            format!(" {action}"),
            Style::default().fg(colors::FG_MUTED),
        ));
    }

    let status_bar = Paragraph::new(Line::from(spans)).style(Style::default().bg(colors::BG_DARK));

    f.render_widget(status_bar, area);
}

fn draw_popup(f: &mut Frame, app: &App) {
    let popup_width = 50.min(f.area().width.saturating_sub(4));
    let popup_height = 10.min(f.area().height.saturating_sub(4));
    let popup_area = Rect {
        x: (f.area().width.saturating_sub(popup_width)) / 2,
        y: (f.area().height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };

    f.render_widget(Clear, popup_area);

    let Some(action) = app.pending_confirmation.as_ref() else {
        return;
    };
    let title = sanitize_control_chars(action.title());
    let prompt = sanitize_control_chars(&action.prompt()).into_owned();
    let content = vec![
        Line::from(""),
        Line::from(Span::styled(
            prompt,
            Style::default()
                .fg(colors::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " Enter ",
                Style::default()
                    .bg(colors::ACCENT_GREEN)
                    .fg(colors::BG_DARK),
            ),
            Span::styled(" Confirm  ", Style::default().fg(colors::FG_MUTED)),
            Span::styled(
                " Esc ",
                Style::default().bg(colors::ACCENT_RED).fg(colors::BG_DARK),
            ),
            Span::styled(" Cancel", Style::default().fg(colors::FG_MUTED)),
        ]),
    ];

    let popup = Paragraph::new(content).alignment(Alignment::Center).block(
        Block::default()
            .title(format!(" {title} "))
            .title_style(
                Style::default()
                    .fg(colors::ACCENT_YELLOW)
                    .add_modifier(Modifier::BOLD),
            )
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(colors::ACCENT_YELLOW))
            .style(Style::default().bg(colors::BG_MEDIUM)),
    );

    f.render_widget(popup, popup_area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn security_tab_tracks_configured_policy_and_reports_invalid_policy() {
        const NAME: &str =
            "cli::tui::ui::tests::security_tab_tracks_configured_policy_and_reports_invalid_policy";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        let directory = tempfile::tempdir().expect("private policy directory");
        let path = directory.path().to_str().expect("UTF-8 fixture path");
        temp_env::with_vars(
            [
                ("OMG_CONFIG_DIR", Some(path)),
                ("OMG_DATA_DIR", Some(path)),
                ("OMG_TEST_MODE", Some("1")),
            ],
            || {
                let policy_path = directory.path().join("policy.toml");
                let mut policy = crate::core::security::SecurityPolicy {
                    allow_aur: false,
                    require_pgp: true,
                    minimum_grade: crate::core::security::SecurityGrade::Verified,
                    advisory_requirement:
                        crate::core::security::policy::AdvisoryRequirement::FreshSnapshot,
                    ..Default::default()
                };
                std::fs::write(&policy_path, toml::to_string(&policy).unwrap()).unwrap();
                let mut app = App::new()
                    .expect("private app state")
                    .with_tab(Tab::Security);
                let render = |app: &App| {
                    let mut terminal = Terminal::new(TestBackend::new(160, 40)).unwrap();
                    terminal.draw(|frame| draw(frame, app)).unwrap();
                    terminal
                        .backend()
                        .buffer()
                        .content()
                        .iter()
                        .map(ratatui::buffer::Cell::symbol)
                        .collect::<String>()
                };
                let text = render(&app);
                assert!(text.contains("Configured policy snapshot"), "{text}");
                assert!(text.contains("AUR: Disabled"), "{text}");
                assert!(text.contains("PGP: Required"), "{text}");
                assert!(text.contains("VERIFIED"), "{text}");
                assert!(
                    text.contains("Advisories: Fresh snapshot required"),
                    "{text}"
                );
                assert!(!text.contains("COMMUNITY"), "{text}");
                policy.advisory_requirement =
                    crate::core::security::policy::AdvisoryRequirement::Review;
                std::fs::write(&policy_path, toml::to_string(&policy).unwrap()).unwrap();
                app.refresh().unwrap();
                assert!(render(&app).contains("Advisories: Review required"));
                std::fs::write(&policy_path, "allow_aur = [broken").unwrap();
                app.refresh()
                    .expect("invalid policy remains visible without closing the UI");
                let text = render(&app);
                assert!(text.contains("Policy unavailable"), "{text}");
                assert!(
                    !text.contains("AUR: Allowed") && !text.contains("AUR: Disabled"),
                    "{text}"
                );
                std::fs::remove_file(&policy_path).unwrap();
                app.refresh().unwrap();
                let text = render(&app);
                assert!(
                    text.contains("AUR: Allowed") && text.contains("PGP: Not required"),
                    "{text}"
                );
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn unknown_coverage_keeps_findings_visible_without_claiming_secure() {
        let mut app = app_on(Tab::Security);
        app.status = Some(crate::daemon::protocol::StatusResult {
            total_packages: 1,
            explicit_packages: 1,
            orphan_packages: 0,
            updates_available: 0,
            security_vulnerabilities: 17,
            vulnerabilities_scanned: true,
            security_unknown_packages: Some(1),
            runtime_versions: vec![],
        });
        let mut terminal = Terminal::new(TestBackend::new(140, 40)).expect("test terminal");
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("security tab");
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(text.contains("PARTIAL COVERAGE"));
        assert!(text.contains("Findings: 17"));
        assert!(text.contains("Unassessed: 1"));
        assert!(!text.contains("SECURE"));
        assert!(text.contains("Policy not loaded"));
        assert!(!text.contains("COMMUNITY"));
    }

    #[cfg(unix)]
    #[test]
    fn dashboard_marks_missing_or_failed_package_status_unavailable() {
        let mut app = app_on(Tab::Dashboard);
        let mut terminal = Terminal::new(TestBackend::new(160, 45)).expect("test terminal");
        let mut render = |app: &App| -> String {
            terminal
                .draw(|frame| draw(frame, app))
                .expect("draw dashboard");
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect()
        };

        let initial = render(&app);
        assert!(initial.contains("Updates unknown"));
        assert!(!initial.contains("System Up-to-date") && !initial.contains("✓"));

        let valid = crate::daemon::protocol::StatusResult {
            total_packages: 12,
            explicit_packages: 8,
            orphan_packages: 0,
            updates_available: 0,
            security_vulnerabilities: 0,
            vulnerabilities_scanned: true,
            security_unknown_packages: Some(0),
            runtime_versions: vec![],
        };
        app.apply_daemon_status(
            true,
            Some(crate::daemon::protocol::StatusResult {
                updates_available: 2,
                orphan_packages: 3,
                ..valid.clone()
            }),
        );
        let pending = render(&app);
        assert!(pending.contains("Update System (2)"));
        assert!(pending.contains("Remove Orphans (3)"));

        for connected in [true, false] {
            app.apply_daemon_status(true, Some(valid.clone()));
            let current = render(&app);
            assert!(current.contains("System Up-to-date") && current.contains("✓"));
            assert!(current.contains("No matches"));

            app.apply_daemon_status(connected, None);
            let unavailable = render(&app);
            assert!(unavailable.contains("Updates unknown"));
            assert!(!unavailable.contains("System Up-to-date") && !unavailable.contains("✓"));
            assert!(!unavailable.contains("No matches"));
            assert!(unavailable.contains("Unreported"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn dashboard_and_security_tab_preserve_reported_advisory_scope() {
        for (findings, unknown, scanned, card, detail, security) in [
            (
                0,
                Some(0),
                true,
                "No matches",
                "Reported coverage",
                "NO REPORTED MATCHES",
            ),
            (
                2,
                Some(0),
                true,
                "2 findings",
                "Reported coverage",
                "FINDINGS",
            ),
            (
                0,
                Some(3),
                true,
                "0 findings",
                "3 unassessed",
                "PARTIAL COVERAGE",
            ),
            (
                2,
                None,
                true,
                "Unreported",
                "Advisory coverage",
                "UNREPORTED",
            ),
            (
                2,
                Some(0),
                false,
                "Unreported",
                "Advisory coverage",
                "UNREPORTED",
            ),
        ] {
            for tab in [Tab::Dashboard, Tab::Security] {
                let mut app = app_on(tab);
                app.status = Some(crate::daemon::protocol::StatusResult {
                    total_packages: 9,
                    explicit_packages: 5,
                    orphan_packages: 0,
                    updates_available: 2,
                    security_vulnerabilities: findings,
                    vulnerabilities_scanned: scanned,
                    security_unknown_packages: unknown,
                    runtime_versions: vec![],
                });
                let mut terminal = Terminal::new(TestBackend::new(160, 45)).expect("test terminal");
                terminal
                    .draw(|frame| draw(frame, &app))
                    .expect("draw advisory scope");
                let text: String = terminal
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(ratatui::buffer::Cell::symbol)
                    .collect();
                if tab == Tab::Dashboard {
                    assert!(text.contains(card) && text.contains(detail), "{text}");
                } else {
                    assert!(text.contains(security), "{text}");
                    if scanned && let Some(unknown) = unknown {
                        assert!(text.contains(&format!("Findings: {findings}")), "{text}");
                        assert!(text.contains(&format!("Unassessed: {unknown}")), "{text}");
                    } else {
                        assert!(
                            text.contains("Findings: n/a") && text.contains("Unassessed: n/a"),
                            "{text}"
                        );
                    }
                }
                assert!(!text.contains("SECURE"), "{text}");
            }
        }
    }

    fn app_on(tab: Tab) -> App {
        App::new_detached().with_tab(tab)
    }

    fn render(tab: Tab, width: u16, height: u16) -> String {
        render_app(&app_on(tab), width, height)
    }

    fn render_app(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
        terminal.draw(|frame| draw(frame, app)).expect("draw tab");
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    /// Builds a backend version through the same validated serde boundary as
    /// cached metadata. Arch ALPM 0.14 rejects non-ASCII version characters.
    fn poisoned_version(raw: &str) -> crate::package_managers::types::Version {
        #[cfg(feature = "arch")]
        {
            serde_json::from_str(&format!(
                r#"{{"pkgver":{},"epoch":null,"pkgrel":{{"major":1,"minor":null}}}}"#,
                serde_json::to_string(raw).expect("json version string")
            ))
            .expect("version fixture must satisfy the backend's serde validation")
        }
        #[cfg(not(feature = "arch"))]
        {
            crate::package_managers::types::Version::new(raw)
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn cached_arch_versions_reject_bidi_before_rendering() {
        let value = serde_json::json!({
            "pkgver": "1.0\u{202e}evil",
            "epoch": null,
            "pkgrel": { "major": 1, "minor": null }
        });
        assert!(serde_json::from_value::<crate::package_managers::types::Version>(value).is_err());
    }

    fn package_app() -> App {
        let mut app = app_on(Tab::Packages);
        app.search_results = (0..50)
            .map(|index| crate::package_managers::SyncPackage {
                name: format!("pkg-{index:02}"),
                version: poisoned_version("1.0"),
                description: "viewport fixture".to_string(),
                repo: "core".to_string(),
                download_size: 0,
                installed: false,
            })
            .collect();
        app
    }

    fn visible_name_cells<'a>(
        terminal: &'a Terminal<TestBackend>,
        name: &str,
    ) -> &'a [ratatui::buffer::Cell] {
        terminal
            .backend()
            .buffer()
            .content()
            .windows(name.len())
            .find(|cells| {
                cells
                    .iter()
                    .map(ratatui::buffer::Cell::symbol)
                    .collect::<String>()
                    == name
            })
            .expect("selected entry must be visible")
    }

    fn assert_visible_selection(terminal: &Terminal<TestBackend>, name: &str) {
        for cell in visible_name_cells(terminal, name) {
            assert_eq!(cell.bg, colors::BG_HIGHLIGHT);
            assert!(cell.modifier.contains(Modifier::BOLD));
        }
    }

    #[test]
    fn package_selection_stays_visible_after_navigation_and_resize() {
        use crate::cli::tui::app::ConfirmationAction;
        use crossterm::event::KeyCode;
        let mut app = package_app();
        let mut terminal = Terminal::new(TestBackend::new(120, 24)).expect("test terminal");
        for _ in 0..40 {
            app.handle_key(KeyCode::Char('j'));
        }
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw selection");
        assert_visible_selection(&terminal, "pkg-40");
        app.handle_key(KeyCode::Enter);
        assert_eq!(
            app.pending_confirmation,
            Some(ConfirmationAction::InstallPackage("pkg-40".to_string()))
        );
        app.handle_key(KeyCode::Esc);
        terminal.backend_mut().resize(100, 18);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw resized selection");
        assert_visible_selection(&terminal, "pkg-40");
        app.handle_key(KeyCode::Up);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw previous selection");
        assert_visible_selection(&terminal, "pkg-39");
        app.handle_key(KeyCode::Enter);
        assert_eq!(
            app.pending_confirmation,
            Some(ConfirmationAction::InstallPackage("pkg-39".to_string()))
        );
    }

    #[test]
    fn package_viewport_keeps_bounded_first_and_last_selections_visible() {
        use crossterm::event::KeyCode;
        let mut app = package_app();
        let mut terminal = Terminal::new(TestBackend::new(120, 24)).expect("test terminal");
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw first selection");
        assert_visible_selection(&terminal, "pkg-00");
        for _ in 0..100 {
            app.handle_key(KeyCode::Down);
        }
        assert_eq!(app.selected_index, 49);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw last selection");
        assert_visible_selection(&terminal, "pkg-49");
        for _ in 0..100 {
            app.handle_key(KeyCode::Char('k'));
        }
        assert_eq!(app.selected_index, 0);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw returned selection");
        assert_visible_selection(&terminal, "pkg-00");
    }

    #[test]
    fn empty_activity_requires_a_loaded_history() {
        let mut terminal = Terminal::new(TestBackend::new(160, 45)).expect("test terminal");
        for (tab, empty_message) in [
            (Tab::Dashboard, "No recent activity"),
            (Tab::Activity, "No activity recorded yet"),
        ] {
            let mut app = app_on(tab);
            app.history_loaded = false;
            terminal.draw(|frame| draw(frame, &app)).expect("draw tab");
            visible_name_cells(&terminal, "Package history unavailable");

            app.history_loaded = true;
            terminal.draw(|frame| draw(frame, &app)).expect("draw tab");
            visible_name_cells(&terminal, empty_message);
        }
    }

    #[test]
    fn activity_selection_stays_visible_after_navigation_and_resize() {
        use crate::core::history::{PackageChange, Transaction};
        use crossterm::event::KeyCode;
        let mut app = app_on(Tab::Activity);
        app.history = (0..25)
            .map(|index| Transaction {
                id: format!("tx-{index}"),
                timestamp: jiff::Timestamp::from_second(0).expect("fixture timestamp"),
                transaction_type: TransactionType::Install,
                changes: vec![PackageChange {
                    architecture: None,
                    name: format!("history-{index:02}"),
                    old_version: None,
                    new_version: Some("1.0".to_string()),
                    source: "core".to_string(),
                }],
                success: true,
            })
            .collect();
        let mut terminal = Terminal::new(TestBackend::new(120, 24)).expect("test terminal");
        for _ in 0..30 {
            app.handle_key(KeyCode::Down);
        }
        assert_eq!(app.selected_index, 19);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw activity selection");
        for cell in visible_name_cells(&terminal, "history-19") {
            assert_eq!(cell.bg, colors::BG_HIGHLIGHT);
        }
        terminal.backend_mut().resize(100, 18);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw resized activity");
        for cell in visible_name_cells(&terminal, "history-19") {
            assert_eq!(cell.bg, colors::BG_HIGHLIGHT);
        }
        for _ in 0..30 {
            app.handle_key(KeyCode::Up);
        }
        assert_eq!(app.selected_index, 0);
        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw first activity");
        for cell in visible_name_cells(&terminal, "history-00") {
            assert_eq!(cell.bg, colors::BG_HIGHLIGHT);
        }
    }

    #[test]
    fn packages_rows_render_sanitized_version_strings() {
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).expect("test terminal");
        let mut app = app_on(Tab::Packages);
        #[cfg(feature = "arch")]
        let raw_version = "1.0\u{1b}[31mevil";
        #[cfg(not(feature = "arch"))]
        let raw_version = "1.0\u{1b}[31m\u{202e}evil";
        app.search_results = vec![crate::package_managers::SyncPackage {
            name: "evil".to_string(),
            version: poisoned_version(raw_version),
            description: "browser".to_string(),
            repo: "AUR".to_string(),
            download_size: 0,
            installed: false,
        }];

        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw packages");
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();

        assert!(
            !rendered.chars().any(char::is_control),
            "package version controls must not reach the TUI buffer"
        );
        assert!(
            !rendered.contains('\u{202e}'),
            "package version bidi overrides must not reach the TUI buffer"
        );
        assert!(
            rendered.contains("1.0[31mevil"),
            "sanitized version text must stay visible"
        );
    }

    #[test]
    fn team_tab_renders_sanitized_team_and_member_names() {
        let mut terminal = Terminal::new(TestBackend::new(200, 40)).expect("test terminal");
        let mut app = app_on(Tab::Team);
        app.team_status = Some(crate::core::env::team::TeamStatus {
            format_version: crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig {
                team_id: "fleet\u{202e}id".to_string(),
                name: "Core\u{1b}[31m\u{202e}Team".to_string(),
                member_id: "me".to_string(),
                remote_url: Some("https://gist\u{202e}example.com/team.git".to_string()),
                auto_push: false,
            },
            lock_hash: String::new(),
            members: vec![crate::core::env::team::TeamMember {
                id: "m\u{202e}1".to_string(),
                name: "\u{202e}nhoj\u{1b}[0m".to_string(),
                env_hash: String::new(),
                last_sync: 0,
                in_sync: false,
                drift_summary: Some("\u{202e}3 files drift".to_string()),
            }],
            updated_at: 0,
        });

        terminal.draw(|frame| draw(frame, &app)).expect("draw team");
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();

        assert!(
            !rendered.chars().any(char::is_control),
            "team name controls must not reach the TUI buffer"
        );
        assert!(
            !rendered.contains('\u{202e}'),
            "team name bidi overrides must not reach the TUI buffer"
        );
        assert!(
            rendered.contains("Core[31mTeam"),
            "sanitized team name must stay visible"
        );
        assert!(
            rendered.contains("nhoj[0m"),
            "sanitized member name must stay visible"
        );
        assert!(
            rendered.contains("fleetid"),
            "sanitized team id must stay visible"
        );
        assert!(
            rendered.contains("https://gistexample.com/team.git"),
            "sanitized remote url must stay visible"
        );
        assert!(
            rendered.contains("m1"),
            "sanitized member id must stay visible"
        );
        assert!(
            rendered.contains("3 files drift"),
            "sanitized drift summary must stay visible"
        );
    }

    #[test]
    fn width_helpers_replace_terminal_controls_before_rendering() {
        let rendered = truncate_width("safe\x1b[31m\ntext", 40);

        assert_eq!(rendered, "safe[31mtext");
        assert!(!rendered.chars().any(char::is_control));
    }

    #[test]
    fn width_helpers_respect_zero_and_wide_character_boundaries() {
        assert_eq!(truncate_width("anything", 0), "");
        assert_eq!(truncate_width("幅幅幅", 3), "幅…");
        assert_eq!(truncate_width("e\u{301}x", 2), "e\u{301}x");
        assert_eq!(pad_display_width("幅", 3), "幅 ");
    }

    #[test]
    fn every_tab_renders_its_state_contract() {
        for (tab, expected) in [
            (Tab::Dashboard, "Usage Stats"),
            (Tab::Packages, "Type / to search packages"),
            (Tab::Runtimes, "Runtimes"),
            (Tab::Security, "UNREPORTED"),
            (Tab::Activity, "Activity Log"),
            (Tab::Team, "Not in a team workspace"),
        ] {
            let rendered = render(tab, 120, 40);
            assert!(
                rendered.contains(expected),
                "{tab:?} must render {expected:?}"
            );
        }
    }

    #[test]
    fn mutation_confirmation_renders_the_exact_destructive_action() {
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).expect("test terminal");
        let mut app = app_on(Tab::Dashboard);
        app.pending_confirmation = Some(crate::cli::tui::app::ConfirmationAction::RemoveOrphans);

        terminal
            .draw(|frame| draw(frame, &app))
            .expect("draw confirmation");
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();

        assert!(rendered.contains("Remove Orphans"));
        assert!(rendered.contains("Remove every orphaned package?"));
        assert!(rendered.contains("Confirm"));
        assert!(rendered.contains("Cancel"));
    }

    #[test]
    fn audit_result_is_visible_until_replaced_by_a_failure() {
        let mut app = app_on(Tab::Security);
        let result = Ok("3 reported vulnerabilities".into());
        super::super::report_action_result(&mut app, result, "security audit");
        assert!(render_app(&app, 120, 40).contains("security audit: 3 reported vulnerabilities"));

        let failure = anyhow::anyhow!("unavailable\u{202e}!");
        super::super::report_action_result(&mut app, Err(failure), "security audit");
        let status = render_app(&app, 120, 40);
        assert!(status.contains("security audit failed: unavailable"));
        assert!(!status.contains('\u{202e}'));
        assert!(app.action_summary.is_none());
    }

    #[test]
    fn security_tab_advertises_only_implemented_actions() {
        let rendered = render(Tab::Security, 120, 40);
        assert!(rendered.contains("Run Security Audit"));
        assert!(!rendered.contains("Fix Vulnerabilities"));
        assert!(!rendered.contains("Edit Policy"));
    }

    #[test]
    fn every_tab_handles_a_small_terminal_without_panicking() {
        for tab in [
            Tab::Dashboard,
            Tab::Packages,
            Tab::Runtimes,
            Tab::Security,
            Tab::Activity,
            Tab::Team,
        ] {
            let rendered = render(tab, 24, 8);
            assert!(!rendered.is_empty(), "{tab:?} must produce a frame");
        }
    }

    #[test]
    fn search_query_and_disk_usage_render_sanitized_and_formatted() {
        let mut pkg_app = app_on(Tab::Packages);
        pkg_app.search_mode = true;
        pkg_app.search_query = "rg\x1b[31m\u{202e}rep".to_string();
        let pkg_frame = render_app(&pkg_app, 120, 24);
        assert!(!pkg_frame.chars().any(char::is_control));
        assert!(!pkg_frame.contains('\u{202e}'));
        assert!(pkg_frame.contains("rg[31mrep"));

        let mut dash_app = app_on(Tab::Dashboard);
        dash_app.system_metrics.disk_usage = 512 * 1024; // 512 MiB in KiB
        dash_app.system_metrics.disk_free = 1536 * 1024; // 1.5 GiB in KiB
        let dash_frame = render_app(&dash_app, 140, 40);
        assert!(dash_frame.contains("512.0 MB"), "{dash_frame}");
        assert!(dash_frame.contains("1.5 GB"), "{dash_frame}");
        assert!(dash_frame.contains("25%"), "{dash_frame}");
    }

    #[cfg(unix)]
    #[test]
    fn runtimes_tab_sanitizes_version_strings() {
        let mut app = app_on(Tab::Runtimes);
        app.status = Some(crate::daemon::protocol::StatusResult {
            total_packages: 0,
            explicit_packages: 0,
            orphan_packages: 0,
            updates_available: 0,
            security_vulnerabilities: 0,
            vulnerabilities_scanned: false,
            security_unknown_packages: None,
            runtime_versions: vec![("node".to_string(), "22.1.0\x1b[31m\u{202e}evil".to_string())],
        });
        let frame = render_app(&app, 120, 24);
        assert!(!frame.chars().any(char::is_control));
        assert!(!frame.contains('\u{202e}'));
        assert!(frame.contains("22.1.0[31mevil"), "{frame}");
    }

    #[test]
    fn team_tab_renders_empty_members_and_all_in_sync_status() {
        let mut empty_app = app_on(Tab::Team);
        empty_app.team_status = Some(crate::core::env::team::TeamStatus {
            format_version: crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig {
                team_id: "eng/core".to_string(),
                name: "Core".to_string(),
                ..Default::default()
            },
            lock_hash: String::new(),
            members: Vec::new(),
            updated_at: 0,
        });
        let empty_frame = render_app(&empty_app, 120, 24);
        assert!(empty_frame.contains("No Members Reported"), "{empty_frame}");

        let mut synced_app = app_on(Tab::Team);
        synced_app.team_status = Some(crate::core::env::team::TeamStatus {
            format_version: crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig {
                team_id: "eng/core".to_string(),
                name: "Core".to_string(),
                ..Default::default()
            },
            lock_hash: "0123456789abcdef".to_string(),
            members: vec![crate::core::env::team::TeamMember {
                id: "alice".to_string(),
                name: "Alice".to_string(),
                env_hash: "0123456789abcdef".to_string(),
                last_sync: 0,
                in_sync: true,
                drift_summary: None,
            }],
            updated_at: 0,
        });
        let synced_frame = render_app(&synced_app, 120, 24);
        assert!(
            synced_frame.contains("All Systems Operational"),
            "{synced_frame}"
        );
    }

    #[test]
    fn lock_hash_popup_prompt_and_repo_are_sanitized_before_rendering() {
        let mut team_app = app_on(Tab::Team);
        team_app.team_status = Some(crate::core::env::team::TeamStatus {
            format_version: crate::core::env::team::TeamStatus::STATUS_FORMAT_VERSION,
            config: crate::core::env::team::TeamConfig {
                team_id: "eng".to_string(),
                name: "Core".to_string(),
                ..Default::default()
            },
            lock_hash: "\x1b[31m\u{202e}deadbeefcafe".to_string(),
            members: Vec::new(),
            updated_at: 0,
        });
        let team_frame = render_app(&team_app, 140, 24);
        assert!(!team_frame.chars().any(char::is_control));
        assert!(!team_frame.contains('\u{202e}'));
        assert!(team_frame.contains("[31mdead"), "{team_frame}");

        let mut pkg_app = app_on(Tab::Packages);
        pkg_app.search_results = vec![crate::package_managers::SyncPackage {
            name: "ripgrep".to_string(),
            version: poisoned_version("1.0"),
            description: "search".to_string(),
            repo: "core\x1b[31m\u{202e}x".to_string(),
            download_size: 0,
            installed: false,
        }];
        let pkg_frame = render_app(&pkg_app, 140, 24);
        assert!(!pkg_frame.chars().any(char::is_control));
        assert!(!pkg_frame.contains('\u{202e}'));
        assert!(pkg_frame.contains("core[31mx"), "{pkg_frame}");

        pkg_app.pending_confirmation =
            Some(crate::cli::tui::app::ConfirmationAction::InstallPackage(
                "ripgrep\x1b[31m\u{202e}!".to_string(),
            ));
        let popup_frame = render_app(&pkg_app, 140, 24);
        assert!(!popup_frame.chars().any(char::is_control));
        assert!(!popup_frame.contains('\u{202e}'));
        assert!(
            popup_frame.contains("Install ripgrep[31m!?"),
            "{popup_frame}"
        );
    }

    #[test]
    fn pad_display_width_handles_equal_shorter_and_longer_inputs() {
        assert_eq!(pad_display_width("exact", 5), "exact");
        assert_eq!(pad_display_width("hi", 5), "hi   ");
        assert_eq!(pad_display_width("abcdefgh", 5), "abcd…");
        assert_eq!(pad_display_width("幅幅幅", 4), "幅…");
    }

    #[test]
    fn transaction_icons_are_non_empty_and_uniform_width() {
        for kind in [
            TransactionType::Install,
            TransactionType::Remove,
            TransactionType::Update,
            TransactionType::Sync,
        ] {
            let icon = transaction_icon(kind);
            assert_eq!(icon.width(), 1, "{kind:?} icon must be 1 column wide");
        }
    }

    #[test]
    fn history_error_is_visible_on_dashboard_and_activity_tabs() {
        for tab in [Tab::Dashboard, Tab::Activity] {
            let mut app = app_on(tab);
            app.apply_history_error("Package history error: corrupt\u{202e}file".to_string());
            let frame = render_app(&app, 160, 40);
            assert!(!frame.contains('\u{202e}'));
            assert!(
                frame.contains("Package history error: corruptfile"),
                "{tab:?}: {frame}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtimes_tab_truncates_long_versions_by_display_width() {
        let mut app = app_on(Tab::Runtimes);
        app.status = Some(crate::daemon::protocol::StatusResult {
            total_packages: 0,
            explicit_packages: 0,
            orphan_packages: 0,
            updates_available: 0,
            security_vulnerabilities: 0,
            vulnerabilities_scanned: false,
            security_unknown_packages: None,
            runtime_versions: vec![(
                "python".to_string(),
                "3.12.9-custom-long-version".to_string(),
            )],
        });
        let frame = render_app(&app, 120, 24);
        assert!(frame.contains("3.12.9-custom-…"), "{frame}");
        assert!(frame.contains("● Active"), "{frame}");
    }

    #[test]
    fn recent_activity_renders_succeeded_and_failed_transactions() {
        use crate::core::history::{Transaction, TransactionType};

        let mut app = app_on(Tab::Dashboard);
        let now = jiff::Timestamp::now();
        app.history = vec![
            Transaction {
                id: "tx-ok".to_string(),
                timestamp: now,
                transaction_type: TransactionType::Install,
                changes: Vec::new(),
                success: true,
            },
            Transaction {
                id: "tx-fail".to_string(),
                timestamp: now,
                transaction_type: TransactionType::Remove,
                changes: Vec::new(),
                success: false,
            },
        ];
        app.history_loaded = true;

        let frame = render_app(&app, 160, 40);
        assert!(frame.contains("Install"), "{frame}");
        assert!(frame.contains("Remove"), "{frame}");
        assert!(frame.contains('✓'), "{frame}");
        assert!(frame.contains('✗'), "{frame}");
    }
}
