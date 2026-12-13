use std::io::Write;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::cli::packages::common::validate_search_query;
use crate::cli::{style, ui};
use crate::core::packages::search::SearchRanker;
use crate::core::{Package, PackageSource};
use crate::package_managers::{Backend, SearchNameKind, VersionDisplay, get_package_manager};

pub(crate) const DEFAULT_SEARCH_LIMIT: usize = crate::cli::modern_ui::SUMMARY_LIST_CAP;

/// Base name for grouping: `firefox-developer-edition-i18n-ach` groups
/// under `firefox-developer-edition-i18n`.
fn group_base(name: &str) -> Option<&str> {
    name.find("-i18n-")
        .map(|index| &name[..index + "-i18n-".len() - 1])
}

/// Order display packages so the user sees intent first: exact name, name
/// prefix, whole-word hits, fuzzy hits, then plain substring hits.
/// Language packs sink below same-tier real packages.
fn rank_display_packages(
    query: &str,
    packages: &mut Vec<DisplayPackage>,
    name_kind: SearchNameKind,
) {
    let mut ranker = SearchRanker::new(query);
    let owned = std::mem::take(packages);
    let mut scored: Vec<_> = owned
        .into_iter()
        .map(|pkg| {
            let name_lower = pkg.name.to_lowercase();
            let kind = if PackageSource::from_label(&pkg.source) == Some(PackageSource::Official) {
                name_kind
            } else {
                SearchNameKind::Literal
            };
            (ranker.score(&name_lower, kind), pkg)
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    packages.extend(scored.into_iter().map(|(_, pkg)| pkg));
}

/// Collapse language-pack floods into one row per base package. The row
/// keeps the first hit's version and source and reports the pack count.
/// An explicit langpack query is never grouped: asking for a pack by name
/// must show that pack, not its base row.
fn group_langpacks(query: &str, packages: Vec<DisplayPackage>) -> Vec<DisplayPackage> {
    let query_lower = query.to_lowercase();
    let mut grouped: Vec<DisplayPackage> = Vec::with_capacity(packages.len());
    let mut positions = std::collections::HashMap::<String, usize>::new();
    for pkg in packages {
        if let Some(base) = group_base(&pkg.name)
            && pkg.name.to_lowercase() != query_lower
        {
            if let Some(&position) = positions.get(base) {
                grouped[position].extra_language_packs += 1;
                continue;
            }
            positions.insert(base.to_owned(), grouped.len());
        }
        grouped.push(pkg);
    }
    grouped
}

/// Rank every path the same way. Collapse language-pack floods only for
/// human output — `--json` keeps real installable names and full rows.
fn present_search_results(
    query: &str,
    mut packages: Vec<DisplayPackage>,
    json: bool,
    limit: usize,
    backend: Backend,
) -> Vec<DisplayPackage> {
    rank_display_packages(query, &mut packages, SearchNameKind::from_backend(backend));
    if !json {
        packages = group_langpacks(query, packages);
    }
    truncate_search_results(&mut packages, limit);
    if let Some(label) = super::common::dnf_search_label(backend) {
        for package in &mut packages {
            if PackageSource::from_label(&package.source) == Some(PackageSource::Official) {
                package.source.replace_range(.., label);
            }
        }
    }
    packages
}

#[cfg(unix)]
use crate::core::client::{DaemonClient, SyncDaemonClient};

#[cfg(feature = "arch")]
use crate::package_managers::AurClient;

#[derive(Serialize)]
struct DisplayPackage {
    name: String,
    #[serde(skip)]
    extra_language_packs: usize,
    version: String,
    description: String,
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    votes: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    popularity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maintainer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_of_date: Option<bool>,
}

impl DisplayPackage {
    fn display_name(&self) -> std::borrow::Cow<'_, str> {
        if self.extra_language_packs == 0 {
            return std::borrow::Cow::Borrowed(&self.name);
        }
        std::borrow::Cow::Owned(format!(
            "{} (+{} language packs)",
            self.name, self.extra_language_packs
        ))
    }

    #[cfg(unix)]
    fn from_wire(p: crate::daemon::protocol::PackageInfo) -> Self {
        Self {
            name: p.name,
            version: p.version,
            description: p.description,
            source: PackageSource::from(p.source).to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        }
    }

    fn from_package(p: Package) -> Self {
        Self {
            name: p.name,
            version: p.version.version_string(),
            description: p.description,
            source: p.source.to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        }
    }

    #[cfg(feature = "arch")]
    fn from_aur_detail(p: crate::package_managers::AurPackageDetail) -> Self {
        Self {
            name: p.name,
            version: p.version,
            description: p.description.unwrap_or_default(),
            source: "AUR".to_string(),
            votes: Some(p.num_votes),
            popularity: Some(p.popularity),
            maintainer: p.maintainer,
            out_of_date: Some(p.out_of_date.is_some()),
            extra_language_packs: 0,
        }
    }
}

pub async fn search(query: &str, detailed: bool, no_aur: bool) -> Result<()> {
    search_with_json(query, detailed, false, no_aur, DEFAULT_SEARCH_LIMIT).await
}

pub async fn search_with_json(
    query: &str,
    detailed: bool,
    json: bool,
    no_aur: bool,
    limit: usize,
) -> Result<()> {
    search_internal(
        query,
        detailed,
        json,
        no_aur,
        limit,
        OfficialSearch::DaemonFirst,
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OfficialSearch {
    DaemonFirst,
    Direct,
}

/// Only simple official-only text searches take the synchronous IPC path.
#[doc(hidden)]
pub async fn search_after_fast_miss(query: &str, limit: usize) -> Result<()> {
    search_internal(query, false, false, true, limit, OfficialSearch::Direct).await
}

fn should_search_aur(query: &str, backend: Backend, no_aur: bool) -> Result<bool> {
    let include = !no_aur && backend == Backend::Arch;
    if include {
        crate::core::packages::search::validate_aur_search_length(query)
            .context("Use --no-aur to search official repositories with a shorter query")?;
    }
    Ok(include)
}

async fn search_internal(
    query: &str,
    detailed: bool,
    json: bool,
    no_aur: bool,
    limit: usize,
    route: OfficialSearch,
) -> Result<()> {
    validate_search_query(query)?;
    let backend = crate::package_managers::resolve_backend()?;
    let include_aur = should_search_aur(query, backend, no_aur)?;

    let route = if super::common::requires_apt_lookup(backend, query) {
        OfficialSearch::Direct
    } else {
        route
    };
    let official_search = search_official_packages(query, limit, route);

    let aur_search = async {
        if !include_aur {
            return Ok(Vec::new());
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(4),
            search_aur_packages(query, detailed),
        )
        .await
        .context("AUR search timed out")?
    };

    // Official results are authoritative and remain useful when optional AUR
    // enrichment is unavailable. Run both concurrently, but bound AUR latency.
    let (official_result, aur_result) = tokio::join!(official_search, aur_search);
    let (mut display_packages, official_total) = official_result?;
    let aur_packages = match aur_result {
        Ok(packages) => packages,
        Err(error) if !display_packages.is_empty() => {
            eprintln!("AUR search unavailable. Showing official repository matches.");
            tracing::debug!(%error, "AUR search failed");
            Vec::new()
        }
        Err(error) => return Err(error).context("Failed to search AUR packages"),
    };
    // Deduplicate: skip AUR packages already present in official results.
    // Borrow the names instead of cloning them; this runs on every search.
    let official_names: std::collections::HashSet<&str> =
        display_packages.iter().map(|p| p.name.as_str()).collect();
    let deduped_aur: Vec<DisplayPackage> = aur_packages
        .into_iter()
        .filter(|p| !official_names.contains(p.name.as_str()))
        .collect();
    let aur_count = deduped_aur.len();
    display_packages.extend(deduped_aur);
    let total_matches = official_total.saturating_add(aur_count);

    crate::core::usage::track_search_result(true);
    display_packages = present_search_results(query, display_packages, json, limit, backend);

    if json {
        let json_str = serde_json::to_string_pretty(&display_packages)
            .context("Failed to serialize search results as JSON")?;
        println!("{json_str}");
        return Ok(());
    }

    if display_packages.is_empty() {
        use crate::cli::components::Components;
        use crate::cli::packages::execute_cmd;
        execute_cmd(Components::no_results(query))?;
        return Ok(());
    }

    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    writeln!(
        stdout,
        "{}",
        crate::cli::modern_ui::phase_header_text("Search", query)
    )?;

    for pkg in display_packages.iter().take(limit) {
        write_package_line(&mut stdout, pkg)?;
    }

    if total_matches > limit {
        writeln!(
            stdout,
            "  {}",
            style::dim(&format!("(+{} more packages...)", total_matches - limit))
        )?;
    }

    writeln!(stdout)?;
    stdout.flush()?;
    drop(stdout);

    if should_offer_picker(json) {
        // The picker performs blocking TTY reads; keep it off the async
        // executor the same way the install suggestion picker does.
        let entries: Vec<(String, String)> = display_packages
            .iter()
            .take(limit)
            .map(|pkg| (pkg.name.clone(), picker_label(pkg)))
            .collect();
        let picked = tokio::task::spawn_blocking(move || pick_package(&entries))
            .await
            .unwrap_or(None);
        if let Some(name) = picked {
            super::info_with_json(&name, false).await?;
        }
    }

    Ok(())
}

/// Interactive detail picker: TTY sessions with human-readable output get
/// one keystroke from list to detail. Piped, JSON, and empty output stay
/// exactly as before.
fn should_offer_picker(json: bool) -> bool {
    !json && console::user_attended()
}

fn picker_label(pkg: &DisplayPackage) -> String {
    format!(
        "{} {} ({})",
        style::sanitize_terminal_text(&pkg.display_name()),
        style::sanitize_terminal_text(&pkg.version),
        pkg.source
    )
}

/// Blocking TTY selection over preformatted `(name, label)` entries.
/// Returns the chosen package name, or `None` on Esc, error, or empty input.
fn pick_package(entries: &[(String, String)]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let labels: Vec<&str> = entries.iter().map(|(_, label)| label.as_str()).collect();
    dialoguer::Select::with_theme(&ui::prompt_theme())
        .with_prompt("Select a package for details")
        .default(0)
        .items(&labels)
        .interact_opt()
        .ok()
        .flatten()
        .and_then(|index| entries.get(index).map(|(name, _)| name.clone()))
}

fn truncate_search_results(packages: &mut Vec<DisplayPackage>, limit: usize) {
    packages.truncate(limit);
}

async fn search_official_packages(
    query: &str,
    limit: usize,
    route: OfficialSearch,
) -> Result<(Vec<DisplayPackage>, usize)> {
    #[cfg(not(unix))]
    let _ = (limit, route);
    #[cfg(unix)]
    if route == OfficialSearch::DaemonFirst
        && let Ok(mut client) = DaemonClient::connect().await
    {
        match client.search(query, Some(limit)).await {
            Ok(res) => {
                return Ok((
                    res.packages
                        .into_iter()
                        .map(DisplayPackage::from_wire)
                        .collect(),
                    res.total,
                ));
            }
            Err(error) => {
                tracing::debug!("Daemon search failed for {query}: {error}");
            }
        }
    }

    let pm = get_package_manager().context("Failed to initialize package manager for search")?;
    let packages = pm
        .search(query)
        .await
        .with_context(|| format!("Failed to search official repositories for {query}"))?;
    let total = packages.len();
    Ok((
        packages
            .into_iter()
            .map(DisplayPackage::from_package)
            .collect(),
        total,
    ))
}

#[cfg(feature = "arch")]
async fn search_aur_packages(query: &str, detailed: bool) -> Result<Vec<DisplayPackage>> {
    if detailed {
        return crate::package_managers::search_detailed(query)
            .await
            .map(|pkgs| {
                pkgs.into_iter()
                    .map(DisplayPackage::from_aur_detail)
                    .collect()
            })
            .with_context(|| format!("Failed to search AUR for {query}"));
    }
    let aur = AurClient::new()?;
    aur.search(query)
        .await
        .map(|pkgs| pkgs.into_iter().map(DisplayPackage::from_package).collect())
        .with_context(|| format!("Failed to search AUR for {query}"))
}

#[cfg(not(feature = "arch"))]
fn search_aur_packages(
    _query: &str,
    _detailed: bool,
) -> std::future::Ready<Result<Vec<DisplayPackage>>> {
    std::future::ready(Ok(Vec::new()))
}

pub fn search_sync_cli(query: &str, detailed: bool, no_aur: bool) -> Result<bool> {
    search_sync_cli_with_limit(query, detailed, no_aur, DEFAULT_SEARCH_LIMIT)
}
pub fn search_sync_cli_with_limit(
    query: &str,
    detailed: bool,
    no_aur: bool,
    limit: usize,
) -> Result<bool> {
    if !crate::cli::packages::common::is_valid_search_query(query) {
        return Ok(false);
    }
    let backend = crate::package_managers::resolve_backend()?;

    if super::common::requires_apt_lookup(backend, query) {
        return Ok(false);
    }

    // Fast path: official-only search via sync client (zero runtime overhead).
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        return search_sync_official_only(query, limit, backend);
    }

    if no_aur || backend != crate::package_managers::Backend::Arch {
        return search_sync_official_only(query, limit, backend);
    }

    // AUR path requires async — create a minimal runtime only when necessary
    if tokio::runtime::Handle::try_current().is_ok() {
        return Ok(false);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        search_with_json(query, detailed, false, no_aur, limit).await?;
        // This runtime is about to be dropped, so a fire-and-forget usage
        // task would be cancelled. Flush at this owned shutdown boundary.
        crate::core::usage::sync_usage_now().await;
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(true)
}

/// Sync-only search: daemon IPC via `SyncDaemonClient`, no tokio runtime.
fn search_sync_official_only(query: &str, limit: usize, backend: Backend) -> Result<bool> {
    #[cfg(not(unix))]
    {
        return Ok(false); // Daemon not supported on Windows
    }

    #[cfg(unix)]
    {
        let mut client = match SyncDaemonClient::acquire() {
            Ok(client) => client,
            // No request was sent. Let the async client retry a restarting daemon.
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(crate::core::client::retryable_connect_error) =>
            {
                return Err(error);
            }
            Err(_) => return Ok(false),
        };

        let Ok(res) = client.search(query, Some(limit)) else {
            return Ok(false);
        };
        drop(client);

        if res.packages.is_empty() {
            use crate::cli::components::Components;
            use crate::cli::packages::execute_cmd;
            execute_cmd(Components::no_results(query))?;
            return Ok(true);
        }

        let mut packages: Vec<DisplayPackage> = res
            .packages
            .into_iter()
            .map(DisplayPackage::from_wire)
            .collect();
        packages = present_search_results(query, packages, false, limit, backend);

        let mut stdout = std::io::BufWriter::new(std::io::stdout());
        writeln!(
            stdout,
            "{}",
            crate::cli::modern_ui::phase_header_text("Search", query)
        )?;

        for pkg in packages.iter().take(limit) {
            write_package_line(&mut stdout, pkg)?;
        }

        if res.total > limit {
            writeln!(
                stdout,
                "  {}",
                style::dim(&format!("(+{} more packages...)", res.total - limit))
            )?;
        }

        writeln!(stdout)?;
        stdout.flush()?;
        drop(stdout);

        // Keep the synchronous detail path when the daemon can still answer.
        if should_offer_picker(false) {
            let entries: Vec<(String, String)> = packages
                .iter()
                .take(limit)
                .map(|pkg| (pkg.name.clone(), picker_label(pkg)))
                .collect();
            if let Some(name) = pick_package(&entries)
                && !matches!(super::info_sync(&name), Ok(true))
            {
                let details = crate::cli::tea::run_blocking_future(async move {
                    super::info_after_fast_miss(&name).await
                });
                if let Err(error) = details.and_then(std::convert::identity) {
                    eprintln!(
                        "Failed to show package details: {}",
                        style::sanitize_terminal_diagnostic(&format!("{error:#}"))
                    );
                }
            }
        }
        Ok(true)
    }
}

fn styled_source(source: &str) -> String {
    if PackageSource::from_label(source) == Some(PackageSource::Aur) {
        style::warning(source)
    } else {
        style::info(source)
    }
}

#[inline]
fn write_package_line<W: Write>(w: &mut W, pkg: &DisplayPackage) -> std::io::Result<()> {
    let source_style = styled_source(&pkg.source);

    write!(
        w,
        "  {} {}  {}",
        style::package(&style::sanitize_terminal_text(&pkg.display_name())),
        style::version(&style::sanitize_terminal_text(&pkg.version)),
        source_style,
    )?;

    if let Some(votes) = pkg.votes {
        write!(
            w,
            " {} {}",
            style::info(&format!("↑{votes}")),
            style::info(&format!("{:.1}", pkg.popularity.unwrap_or(0.0)))
        )?;
    }
    if pkg.out_of_date == Some(true) {
        write!(w, " {}", style::error("[OUT OF DATE]"))?;
    }

    writeln!(w)
}

#[cfg(test)]
mod tests;
