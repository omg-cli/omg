use anyhow::{Context, Result};

use crate::cli::style;

// EOL data lives in `runtimes::eol` (shared with security.rs).
/// Check for end-of-life runtimes
pub(super) fn check_eol_runtimes() -> Result<usize> {
    let mut issues = 0;
    let mut probed = 0;
    let mut unknown = 0;
    let now = jiff::Timestamp::now();
    let warning_ts = crate::runtimes::eol::eol_warning_cutoff(now)
        .context("Failed to compute EOL warning window")?;

    // Get installed runtime versions
    let runtimes = [
        "node", "python", "rust", "go", "ruby", "java", "bun", "deno",
    ];

    for runtime in &runtimes {
        if let Some(version) = crate::runtimes::probe_version(runtime) {
            probed += 1;
            // Check against EOL dates. The canonical table is application
            // data, so malformed dates are a defect and must not silently
            // classify an unsupported runtime as healthy.
            let mut eol_warning = None;

            let components = crate::runtimes::eol::version_components(&version);
            let Some(entry) = crate::runtimes::eol::find_eol_entry(runtime, &components) else {
                println!(
                    "  {} {} {} - {}",
                    style::warning("?"),
                    style::runtime(runtime),
                    style::version(&version),
                    style::dim("Support data unavailable")
                );
                unknown += 1;
                continue;
            };
            let eol_date =
                jiff::civil::Date::strptime("%Y-%m-%d", entry.eol_date).with_context(|| {
                    format!(
                        "Invalid EOL date {:?} for {runtime} in the canonical runtime table",
                        entry.eol_date
                    )
                })?;
            let zoned = eol_date
                .at(0, 0, 0, 0)
                .to_zoned(jiff::tz::TimeZone::UTC)
                .context("Failed to convert runtime EOL date to UTC")?;
            let eol_timestamp = zoned.timestamp();
            if now > eol_timestamp {
                eol_warning = Some(format!("EOL since {}", entry.eol_date));
            } else if warning_ts > eol_timestamp {
                eol_warning = Some(format!("EOL on {}", entry.eol_date));
            }

            if let Some(warning) = eol_warning {
                println!(
                    "  {} {} {} - {}",
                    style::warning("⚠"),
                    style::runtime(runtime),
                    style::version(&version),
                    style::error(&warning)
                );
                issues += 1;
            } else {
                println!(
                    "  {} {} {}",
                    style::success("✓"),
                    style::runtime(runtime),
                    style::version(&version)
                );
            }
        }
    }

    if probed == 0 {
        println!("  {}", style::dim("No managed runtimes were detected."));
    } else if issues == 0 && unknown == 0 {
        println!(
            "  {}",
            style::dim("All detected runtimes are within support period.")
        );
    }

    Ok(issues)
}
