//! Local usage statistics and the dashboard configuration hint.

use crate::cli::style;
use anyhow::{Context, Result};

/// Show usage statistics
pub fn stats(json: bool) -> Result<()> {
    use crate::core::usage::UsageStats;

    // Value-estimate model: average software-engineer compensation spread over
    // a standard 2080-hour work year. Presentation-only estimate.
    const ASSUMED_ANNUAL_SALARY_USD: f64 = 150_000.0;
    const ASSUMED_WORK_HOURS_PER_YEAR: f64 = 2080.0;

    let stats = UsageStats::load().context("Failed to load usage statistics")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&stats)?);
        return Ok(());
    }

    println!("\n{}", style::header("OMG Usage Statistics"));
    println!("{}", style::dim(&"─".repeat(50)));

    // Time saved
    println!(
        "\n  {} {}",
        style::success("Time Saved:"),
        style::header(&stats.time_saved_human())
    );

    // Total commands
    println!(
        "  {} {}",
        style::info("Total Commands:"),
        stats.total_commands
    );

    // Today's activity
    println!(
        "  {} {}",
        style::info("Queries Today:"),
        stats.queries_today
    );
    println!(
        "  {} {}",
        style::info("Queries This Month:"),
        stats.queries_this_month
    );

    // Top commands
    let top = stats.top_commands();
    if !top.is_empty() {
        println!("\n  {}", style::header("Most Used Commands:"));
        for (cmd, count) in top {
            println!(
                "    {} {} ({}x)",
                style::arrow("→"),
                style::command(&cmd),
                count
            );
        }
    }

    // Streak info
    if stats.current_streak > 0 {
        println!(
            "\n  {} {} day streak {}",
            style::success("🔥 Current Streak:"),
            stats.current_streak,
            if stats.current_streak == stats.longest_streak {
                "(personal best!)"
            } else {
                ""
            }
        );
        if stats.longest_streak > stats.current_streak {
            println!(
                "    {} Longest: {} days",
                style::dim("📊"),
                stats.longest_streak
            );
        }
    }

    // Achievements
    if !stats.achievements.is_empty() {
        println!("\n  {}", style::header("🏆 Achievements:"));
        for achievement in &stats.achievements {
            println!(
                "    {} {} - {}",
                achievement.emoji(),
                style::success(achievement.name()),
                style::dim(achievement.description())
            );
        }
    }

    // Pro features (if applicable)
    if stats.sbom_generated > 0 || stats.vulnerabilities_found > 0 {
        println!("\n  {}", style::header("Security Stats:"));
        println!(
            "    {} SBOMs Generated: {}",
            style::arrow("→"),
            stats.sbom_generated
        );
        println!(
            "    {} Vulnerabilities Found: {}",
            style::arrow("→"),
            stats.vulnerabilities_found
        );
    }

    // Dollar savings calculation
    let time_saved_hours = stats.time_saved_ms as f64 / 3_600_000.0;
    let hourly_rate = ASSUMED_ANNUAL_SALARY_USD / ASSUMED_WORK_HOURS_PER_YEAR;
    let dollar_savings = time_saved_hours * hourly_rate;

    if dollar_savings > 0.01 {
        println!(
            "\n  {} ${:.2}",
            style::success("Estimated Value Saved:"),
            dollar_savings
        );
        println!(
            "    {}",
            style::dim("(Based on $150k/yr avg software engineer salary)")
        );
    }

    println!();

    // Configuration is known locally; displaying it does not prove an upload.
    let telemetry_enabled = !crate::core::telemetry::is_telemetry_opt_out();
    let dashboard_configured = telemetry_enabled
        && crate::core::license::load_license().is_some_and(|license| license.is_token_valid());
    print_dashboard_sync_hint(telemetry_enabled, dashboard_configured);

    println!();
    Ok(())
}

pub(super) fn print_dashboard_sync_hint(telemetry_enabled: bool, dashboard_configured: bool) {
    if !telemetry_enabled {
        println!("  {}", style::dim("Dashboard sync disabled"));
    } else if dashboard_configured {
        println!("  {}", style::info("Dashboard sync configured"));
    } else {
        #[cfg(feature = "license")]
        println!(
            "  {} {}",
            style::dim("Tip:"),
            style::dim("omg account link --token-stdin  — read your dashboard token from stdin")
        );
        #[cfg(not(feature = "license"))]
        println!("  {}", style::dim("Dashboard sync not configured"));
    }
}
