//! Filter and display recorded transactions.

use crate::cli::{TransactionTypeFilter, style};
use anyhow::{Context, Result};

/// First 8 characters of a transaction ID, tolerating shorter persisted IDs.
pub(super) fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

pub fn history(
    limit: usize,
    search: Option<&str>,
    transaction_type: Option<TransactionTypeFilter>,
    from: Option<&str>,
    to: Option<&str>,
    json: bool,
) -> Result<()> {
    let history_mgr = crate::core::history::HistoryManager::new()?;
    let entries = history_mgr.load()?;

    let type_filter = transaction_type.map(|filter| match filter {
        TransactionTypeFilter::Install => crate::core::history::TransactionType::Install,
        TransactionTypeFilter::Remove => crate::core::history::TransactionType::Remove,
        TransactionTypeFilter::Update => crate::core::history::TransactionType::Update,
        TransactionTypeFilter::Sync => crate::core::history::TransactionType::Sync,
    });

    let parse_date = |value: &str| {
        jiff::civil::Date::strptime("%Y-%m-%d", value)
            .with_context(|| format!("Invalid date '{value}'; expected YYYY-MM-DD"))
    };
    let from_date = from.map(parse_date).transpose()?;
    let to_date = to.map(parse_date).transpose()?;
    let search_lower = search.map(str::to_lowercase);

    // Filter entries
    let filtered: Vec<_> = entries
        .iter()
        .rev()
        .filter(|entry| {
            // Filter by transaction type
            if let Some(ref t) = type_filter
                && entry.transaction_type != *t
            {
                return false;
            }

            // Filter by search term (package name).
            if let Some(query_lower) = &search_lower {
                let matches = entry
                    .changes
                    .iter()
                    .any(|change| change.display_name().to_lowercase().contains(query_lower));
                if !matches {
                    return false;
                }
            }

            // Filter by date range
            if let Some(ref from_d) = from_date {
                let entry_date = entry
                    .timestamp
                    .to_zoned(jiff::tz::TimeZone::system())
                    .date();
                if entry_date < *from_d {
                    return false;
                }
            }
            if let Some(ref to_d) = to_date {
                let entry_date = entry
                    .timestamp
                    .to_zoned(jiff::tz::TimeZone::system())
                    .date();
                if entry_date > *to_d {
                    return false;
                }
            }

            true
        })
        .take(limit)
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
        return Ok(());
    }

    let header = if search.is_some() || transaction_type.is_some() || from.is_some() || to.is_some()
    {
        "Transaction History (filtered)".to_string()
    } else {
        format!("Transaction History (last {limit})")
    };
    println!("{} {}\n", style::header("OMG"), header);

    if filtered.is_empty() {
        println!("  {}", style::dim("No matching transactions found"));
        if search.is_some() {
            println!(
                "  {}",
                style::dim("Try a different search term or remove filters.")
            );
        }
        return Ok(());
    }

    for entry in filtered {
        let timestamp = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S");
        let status = if entry.success {
            style::success("✓")
        } else {
            style::error("✗")
        };

        println!(
            "{} {} [{}] - {} {}",
            status,
            style::dim(&timestamp.to_string()),
            style::info(short_id(&entry.id)),
            style::warning(&entry.transaction_type.to_string()),
            style::dim(&format!("({} changes)", entry.changes.len()))
        );

        // If searching, highlight matching packages.
        for change in &entry.changes {
            let name = crate::cli::style::sanitize_terminal_text(&change.display_name());
            let pkg_display = if let Some(ref query_lower) = search_lower {
                if name.to_lowercase().contains(query_lower) {
                    style::success(&name)
                } else {
                    style::package(&name)
                }
            } else {
                style::package(&name)
            };

            println!(
                "    {} {} {} → {}",
                style::arrow("→"),
                pkg_display,
                style::dim(change.old_version.as_deref().unwrap_or("None")),
                style::version(change.new_version.as_deref().unwrap_or("None"))
            );
        }
        println!();
    }

    Ok(())
}
