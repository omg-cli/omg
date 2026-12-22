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
///
/// Returns the precomputed lowercase package names aligned 1:1 with `packages`
/// so downstream grouping does not recompute `to_lowercase()`.
fn rank_display_packages(
    query: &str,
    packages: &mut Vec<DisplayPackage>,
    name_kind: SearchNameKind,
) -> Vec<String> {
    let mut ranker = SearchRanker::new(query);
    let owned = std::mem::take(packages);
    let mut scored: Vec<_> = owned
        .into_iter()
        .map(|pkg| {
            let name_lower = pkg.name.to_lowercase();
            let kind = pkg.name_kind(name_kind);
            (ranker.score(&name_lower, kind), pkg, name_lower)
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let mut names_lower = Vec::with_capacity(scored.len());
    for (_, pkg, name_lower) in scored {
        packages.push(pkg);
        names_lower.push(name_lower);
    }
    names_lower
}

/// Collapse language packs into one row per base package and source.
/// An explicit langpack query is never grouped: asking for a pack by name
/// must show that pack, not its base row.
fn group_langpacks(
    query: &str,
    packages: Vec<DisplayPackage>,
    names_lower: &[String],
    name_kind: SearchNameKind,
) -> Vec<DisplayPackage> {
    debug_assert_eq!(packages.len(), names_lower.len());
    let query_lower = query.to_lowercase();
    let mut grouped: Vec<DisplayPackage> = Vec::with_capacity(packages.len());
    let mut positions = std::collections::HashMap::<String, Vec<(String, usize)>>::new();
    for (pkg, name_lower) in packages.into_iter().zip(names_lower) {
        if let Some(base) = group_base(&pkg.name)
            && pkg
                .name_kind(name_kind)
                .exact_key(&query_lower, name_lower)
                .is_none()
        {
            if let Some(entries) = positions.get_mut(base) {
                if let Some((_, index)) = entries.iter().find(|(source, _)| source == &pkg.source) {
                    grouped[*index].extra_language_packs += 1;
                    continue;
                }
                entries.push((pkg.source.clone(), grouped.len()));
            } else {
                positions.insert(base.to_owned(), vec![(pkg.source.clone(), grouped.len())]);
            }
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
    let name_kind = SearchNameKind::from_backend(backend);
    let names_lower = rank_display_packages(query, &mut packages, name_kind);
    if !json {
        packages = group_langpacks(query, packages, &names_lower, name_kind);
    }
    packages.truncate(limit);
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
    fn name_kind(&self, backend_kind: SearchNameKind) -> SearchNameKind {
        if PackageSource::from_label(&self.source) == Some(PackageSource::Official) {
            backend_kind
        } else {
            SearchNameKind::Literal
        }
    }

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
    search_internal(query, detailed, false, no_aur, DEFAULT_SEARCH_LIMIT).await
}

pub async fn search_with_json(
    query: &str,
    detailed: bool,
    json: bool,
    no_aur: bool,
    limit: usize,
) -> Result<()> {
    search_internal(query, detailed, json, no_aur, limit).await
}

fn should_search_aur(query: &str, backend: Backend, no_aur: bool) -> Result<bool> {
    let include = !no_aur && backend == Backend::Arch;
    if include {
        crate::core::packages::search::validate_aur_search_length(query)
            .context("Use --no-aur to search official repositories with a shorter query")?;
    }
    Ok(include)
}

fn warn_aur_search_unavailable(json: bool) {
    if !json && crate::cli::modern_ui::output_mode() != crate::cli::modern_ui::OutputMode::Quiet {
        eprintln!("AUR search unavailable. Showing official repository matches.");
    }
}

async fn maybe_run_async_picker(
    offer: bool,
    packages: &[DisplayPackage],
    pick: impl FnOnce(&[(String, String)]) -> Result<Option<String>> + Send + 'static,
) -> Result<Option<String>> {
    if !offer {
        return Ok(None);
    }
    let entries = picker_entries(packages);
    tokio::task::spawn_blocking(move || pick(&entries))
        .await
        .context("Package selection prompt task failed")?
}

#[cfg(unix)]
fn info_after_fast_miss_blocking(target: String) -> Result<()> {
    crate::cli::tea::run_blocking_future(async move { super::info_after_fast_miss(&target).await })
        .and_then(std::convert::identity)
}

#[cfg(unix)]
fn show_picked_package_details(
    name: &str,
    sync_lookup: impl FnOnce(&str) -> Result<bool>,
    async_fallback: impl FnOnce(String) -> Result<()>,
) {
    let details = match sync_lookup(name) {
        Ok(true) => Ok(()),
        Ok(false) => async_fallback(name.to_owned()),
        Err(error) => Err(error),
    };
    if let Err(error) = details {
        eprintln!(
            "Failed to show package details: {}",
            style::sanitize_terminal_diagnostic(&format!("{error:#}"))
        );
    }
}

async fn search_internal(
    query: &str,
    detailed: bool,
    json: bool,
    no_aur: bool,
    limit: usize,
) -> Result<()> {
    validate_search_query(query)?;
    let backend = crate::package_managers::resolve_backend()?;
    let include_aur = should_search_aur(query, backend, no_aur)?;

    let official_search = search_official_packages(query, limit);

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
            warn_aur_search_unavailable(json);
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

    write_search_results(
        std::io::BufWriter::new(std::io::stdout()),
        query,
        &display_packages,
        total_matches,
    )?;

    run_picker_and_show_info(should_offer_picker(json), &display_packages, pick_package).await
}

async fn run_picker_and_show_info(
    offer_picker: bool,
    display_packages: &[DisplayPackage],
    picker: fn(&[(String, String)]) -> Result<Option<String>>,
) -> Result<()> {
    if let Some(name) = maybe_run_async_picker(offer_picker, display_packages, picker).await? {
        super::info_with_json(&name, false).await?;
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
/// Returns the chosen package name, `Ok(None)` on Esc/q or empty input, or
/// `Err` if reading from the terminal fails.
fn pick_package(entries: &[(String, String)]) -> Result<Option<String>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let labels: Vec<&str> = entries.iter().map(|(_, label)| label.as_str()).collect();
    let selection = dialoguer::Select::with_theme(&ui::prompt_theme())
        .with_prompt("Select a package for details")
        .default(0)
        .items(&labels)
        .interact_opt()
        .context("Failed to read package selection from terminal")?;
    Ok(selection.and_then(|index| entries.get(index).map(|(name, _)| name.clone())))
}

fn picker_entries(packages: &[DisplayPackage]) -> Vec<(String, String)> {
    packages
        .iter()
        .map(|pkg| (pkg.name.clone(), picker_label(pkg)))
        .collect()
}

fn write_search_results(
    mut out: impl Write,
    query: &str,
    packages: &[DisplayPackage],
    total: usize,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{}",
        crate::cli::modern_ui::phase_header_text("Search", query)
    )?;
    let mut remaining = total.saturating_sub(packages.len());
    for pkg in packages {
        write_package_line(&mut out, pkg)?;
        remaining = remaining.saturating_sub(pkg.extra_language_packs);
    }
    if remaining > 0 {
        writeln!(
            out,
            "  {}",
            style::dim(&format!("(+{remaining} more packages...)"))
        )?;
    }
    writeln!(out)?;
    out.flush()
}

async fn search_official_packages(
    query: &str,
    limit: usize,
) -> Result<(Vec<DisplayPackage>, usize)> {
    #[cfg(unix)]
    if let Ok(mut client) = DaemonClient::connect().await {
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

    // Fast path: official-only search via sync client (zero runtime overhead).
    if no_aur || backend != Backend::Arch {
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
        search_internal(query, detailed, false, no_aur, limit).await?;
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
        let Ok(mut client) = SyncDaemonClient::acquire() else {
            return Ok(false); // Daemon not running; caller falls back to async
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

        write_search_results(
            std::io::BufWriter::new(std::io::stdout()),
            query,
            &packages,
            res.total,
        )?;

        // Keep the synchronous detail path when the daemon can still answer.
        if should_offer_picker(false) {
            let entries = picker_entries(&packages);
            if let Some(name) = pick_package(&entries)? {
                show_picked_package_details(&name, super::info_sync, info_after_fast_miss_blocking);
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
mod tests {
    use super::*;

    #[cfg(unix)]
    fn assert_wire_search_json_source(
        wire_source: crate::daemon::protocol::WirePackageSource,
        expected_source: &str,
    ) {
        let package = DisplayPackage::from_wire(crate::daemon::protocol::PackageInfo {
            name: "tree.x86_64".to_string(),
            version: "2:2.2.1-4.fc44".to_string(),
            description: "List \"directories\"\nrecursively".to_string(),
            source: wire_source,
        });
        let actual =
            serde_json::to_value(package).expect("serialize real wire-derived display row");
        assert_eq!(
            actual,
            serde_json::json!({
                "name": "tree.x86_64",
                "version": "2:2.2.1-4.fc44",
                "description": "List \"directories\"\nrecursively",
                "source": expected_source,
            }),
        );
    }

    #[test]
    #[cfg(unix)]
    fn search_json_source_official_wire_record() {
        assert_wire_search_json_source(
            crate::daemon::protocol::WirePackageSource::Official,
            "Official",
        );
    }

    #[test]
    #[cfg(unix)]
    fn search_json_source_aur_wire_record() {
        assert_wire_search_json_source(crate::daemon::protocol::WirePackageSource::Aur, "AUR");
    }

    #[test]
    #[cfg(unix)]
    fn search_json_source_apt_wire_record() {
        assert_wire_search_json_source(crate::daemon::protocol::WirePackageSource::Apt, "Official");
    }

    #[test]
    #[cfg(not(feature = "arch"))]
    fn search_json_source_native_record() {
        let package = DisplayPackage::from_package(Package {
            name: "tree.x86_64".to_string(),
            version: crate::package_managers::types::Version::new("2:2.2.1-4.fc44"),
            description: "List \"directories\"\nrecursively".to_string(),
            source: PackageSource::Official,
            installed: false,
        });
        assert_eq!(
            serde_json::to_value(package).expect("serialize real native display row"),
            serde_json::json!({
                "name": "tree.x86_64",
                "version": "2:2.2.1-4.fc44",
                "description": "List \"directories\"\nrecursively",
                "source": "Official",
            }),
        );
    }

    /// Format a package through the real production writer so the tests
    /// assert the exact output users see instead of a duplicated format
    /// string.
    fn format_package(pkg: &super::DisplayPackage) -> String {
        let mut buf = Vec::new();
        write_package_line(&mut buf, pkg).expect("in-memory writer cannot fail");
        String::from_utf8(buf).expect("writer only emits UTF-8")
    }

    fn display(name: &str) -> DisplayPackage {
        DisplayPackage {
            name: name.to_string(),
            version: "1".to_string(),
            description: String::new(),
            source: "Official".to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        }
    }

    fn fedora_presentation(
        query: &str,
        packages: Vec<DisplayPackage>,
        json: bool,
        limit: usize,
    ) -> Vec<DisplayPackage> {
        present_search_results(query, packages, json, limit, Backend::Fedora)
    }

    #[test]
    fn fedora_search_literal_contexts_keep_qualified_names_literal() {
        use crate::package_managers::Backend;
        for backend in [
            Backend::Arch,
            Backend::Debian,
            Backend::MacOS,
            Backend::Mock,
        ] {
            let results = present_search_results(
                "tree",
                vec![
                    display("tree-sitter-cli.x86_64"),
                    display("tree-sitter-srpm-macros.noarch"),
                    display("tree.x86_64"),
                ],
                true,
                1,
                backend,
            );
            assert_eq!(results[0].name, "tree-sitter-cli.x86_64", "{backend:?}");
        }
    }

    #[test]
    fn fedora_search_basename_survives_limit_writer_and_json() {
        for json in [false, true] {
            let mut exact = display("tree.x86_64");
            exact.version = "2:2.2.1-4.fc44".into();
            exact.description = "List directories recursively".into();
            let results = fedora_presentation(
                "tree",
                vec![
                    display("tree-sitter-cli.x86_64"),
                    display("tree-sitter-srpm-macros.noarch"),
                    exact,
                ],
                json,
                1,
            );
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].name, "tree.x86_64");
            assert_eq!(results[0].version, "2:2.2.1-4.fc44");
            assert_eq!(results[0].description, "List directories recursively");
            assert_eq!(results[0].source, "DNF");
            let serialized = serde_json::to_value(&results).expect("serialize ranked records");
            assert_eq!(serialized[0]["name"], "tree.x86_64");
            assert_eq!(serialized[0]["version"], "2:2.2.1-4.fc44");
            assert_eq!(serialized[0]["description"], "List directories recursively");
            assert_eq!(serialized[0]["source"], "DNF");
            let rendered = format_package(&results[0]);
            assert!(rendered.contains("tree.x86_64"), "{rendered}");
            assert!(rendered.contains("2:2.2.1-4.fc44"), "{rendered}");
            assert!(rendered.contains("DNF"), "{rendered}");
        }
    }

    #[test]
    fn fedora_search_full_identity_precedes_colliding_rpm_basename() {
        for limit in [1, 10] {
            let results = fedora_presentation(
                "tree.x86_64",
                vec![
                    display("tree.x86_64.aarch64"),
                    display("tree.x86_64-extra.noarch"),
                    display("tree.x86_64"),
                ],
                true,
                limit,
            );
            assert_eq!(results[0].name, "tree.x86_64");
            if limit == 10 {
                assert_eq!(results[1].name, "tree.x86_64.aarch64");
            }
        }
    }

    #[test]
    fn fedora_search_dotted_and_multiarch_basenames_keep_qualified_ties() {
        let python = fedora_presentation(
            "python3.13",
            vec![
                display("python3.13-tools.x86_64"),
                display("python3.13.x86_64"),
            ],
            true,
            1,
        );
        assert_eq!(python[0].name, "python3.13.x86_64");
        let results = fedora_presentation(
            "tree",
            vec![
                display("tree-sitter-cli.x86_64"),
                display("tree.x86_64"),
                display("tree.noarch"),
                display("tree.aarch64"),
            ],
            true,
            10,
        );
        let names: Vec<_> = results
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "tree.aarch64",
                "tree.noarch",
                "tree.x86_64",
                "tree-sitter-cli.x86_64"
            ]
        );
    }

    #[test]
    fn fedora_search_aur_and_unknown_sources_keep_literal_names() {
        for source in ["AUR", "aur", "unknown"] {
            let mut neighbor = display("tree.aarch64");
            neighbor.source = source.into();
            let results =
                fedora_presentation("tree", vec![neighbor, display("tree.x86_64")], true, 10);
            assert_eq!(results[0].name, "tree.x86_64", "{source}");
            assert_eq!(results[1].name, "tree.aarch64");
            assert_eq!(results[1].source, source);
        }
        assert!(fedora_presentation("tree", vec![display("tree.x86_64")], true, 0).is_empty());
    }

    #[test]
    fn output_limit_applies_before_json_serialization() {
        let packages = present_search_results(
            "package",
            (0..3).map(|i| display(&format!("package-{i}"))).collect(),
            true,
            2,
            Backend::Arch,
        );
        let json = serde_json::to_value(&packages).expect("serialize search results");
        assert_eq!(json.as_array().map(Vec::len), Some(2));
    }

    fn group_langpacks_for_test(
        query: &str,
        packages: Vec<DisplayPackage>,
        name_kind: SearchNameKind,
    ) -> Vec<DisplayPackage> {
        let names_lower: Vec<String> = packages.iter().map(|p| p.name.to_lowercase()).collect();
        group_langpacks(query, packages, &names_lower, name_kind)
    }

    #[test]
    fn search_footer_excludes_packs_already_counted_in_a_group() -> Result<()> {
        let rows = group_langpacks_for_test(
            "app",
            vec![display("app-i18n-fr"), display("app-i18n-es")],
            SearchNameKind::Literal,
        );
        let mut output = Vec::new();
        write_search_results(&mut output, "app", &rows, 5)?;
        assert!(String::from_utf8(output)?.contains("(+3 more packages...)"));
        Ok(())
    }

    #[tokio::test]
    async fn search_helpers_cover_aur_warning_picker_details_and_write_errors() {
        struct FailAfter(usize);
        impl std::io::Write for FailAfter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other("broken pipe"));
                }
                self.0 -= 1;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let pick_git = |_: &[(String, String)]| Ok(Some("git".into()));

        warn_aur_search_unavailable(false);
        warn_aur_search_unavailable(true);

        let skipped = maybe_run_async_picker(false, &[display("git")], pick_git)
            .await
            .expect("skipped picker");
        assert_eq!(skipped, None);

        let picked = maybe_run_async_picker(true, &[display("git")], pick_git)
            .await
            .expect("picker task ok");
        assert_eq!(picked.as_deref(), Some("git"));
        assert!(
            maybe_run_async_picker(true, &[], |_| Err(anyhow::anyhow!("tty err")))
                .await
                .is_err()
        );

        for fail_at in 0..8 {
            let _ = write_search_results(FailAfter(fail_at), "app", &[display("app")], 5);
        }
        write_search_results(FailAfter(100), "app", &[display("app")], 5).expect("writer flush");

        #[cfg(unix)]
        {
            let ok_async = |_: String| Ok(());
            show_picked_package_details("git", |_| Ok(true), ok_async);
            show_picked_package_details("git", |_| Ok(false), ok_async);
            show_picked_package_details("git", |_| Ok(false), |_| Err(anyhow::anyhow!("miss")));
            show_picked_package_details("git", |_| Err(anyhow::anyhow!("sync err")), ok_async);
        }
    }

    #[cfg(unix)]
    #[test]
    fn info_after_fast_miss_blocking_rejects_invalid_selector() {
        assert!(info_after_fast_miss_blocking("invalid picker name".into()).is_err());
    }

    #[test]
    fn package_writer_strips_terminal_control_sequences() {
        let package = DisplayPackage {
            name: "safe\x1b]52;c;secret\x07".to_string(),
            version: "1\nforged".to_string(),
            description: "not rendered".to_string(),
            source: "official".to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        };

        let output = format_package(&package);
        assert!(!output.contains('\x1b'));
        assert!(!output.contains('\x07'));
        assert!(!output.contains("\nforged"));
        assert!(!output.contains("not rendered"));
    }

    #[test]
    fn firefox_exact_match_sorts_first() {
        let mut packages = vec![
            display("browserpass-firefox"),
            display("firefox-developer-edition-i18n-af"),
            display("firefox"),
            display("firefox-adblock-plus"),
            display("curl-impersonate"),
        ];
        rank_display_packages("firefox", &mut packages, SearchNameKind::Literal);
        let names: Vec<&str> = packages.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(names[0], "firefox");
        assert!(names.contains(&"firefox-adblock-plus"));
        assert_eq!(names.last(), Some(&"curl-impersonate"));
    }

    #[test]
    fn langpacks_sink_below_real_packages() {
        let mut packages = vec![
            display("firefox-developer-edition-i18n-af"),
            display("firefox-developer-edition"),
        ];
        rank_display_packages("firefox", &mut packages, SearchNameKind::Literal);
        assert_eq!(packages[0].name, "firefox-developer-edition");
    }

    #[test]
    fn picker_is_json_and_pipe_safe() {
        assert!(!should_offer_picker(true));
        assert_eq!(should_offer_picker(false), console::user_attended());
    }

    #[test]
    fn picker_labels_carry_name_version_source() {
        assert_eq!(picker_label(&display("firefox")), "firefox 1 (Official)");
    }

    #[test]
    fn picker_propagates_terminal_errors_and_handles_empty_entries() {
        let entries = vec![("firefox".to_string(), "firefox 1 (Official)".to_string())];
        assert_eq!(pick_package(&[]).expect("empty entries"), None);
        if !console::user_attended() {
            assert!(
                pick_package(&entries).is_err(),
                "terminal IO errors from interact_opt must not be silently swallowed"
            );
        }
    }

    #[test]
    fn langpacks_collapse_into_one_group_row() {
        let packages = vec![
            display("firefox"),
            display("firefox-developer-edition-i18n-af"),
            display("firefox-developer-edition-i18n-an"),
            display("firefox-developer-edition-i18n-ar"),
        ];
        let grouped = group_langpacks_for_test("firefox", packages, SearchNameKind::Literal);
        assert_eq!(grouped.len(), 2);
        let name = "firefox-developer-edition-i18n-af";
        assert_eq!(grouped[1].name, name);
        assert_eq!(
            picker_label(&grouped[1]),
            format!("{name} (+2 language packs) 1 (Official)")
        );
        assert!(format_package(&grouped[1]).contains(&format!("{name} (+2 language packs)")));
    }

    #[test]
    fn langpacks_keep_aur_and_official_picker_entries_separate() {
        let mut aur = display("app-i18n-fr");
        aur.source = "AUR".to_string();
        let grouped = group_langpacks_for_test(
            "app",
            vec![display("app-i18n-es"), aur],
            SearchNameKind::Literal,
        );
        let entries = picker_entries(&grouped);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0, "app-i18n-fr");
        assert!(entries[1].1.contains("AUR"));
    }

    #[test]
    fn language_pack_groups_survive_interleaved_search_ranks() {
        let mut packages = vec![
            display("firefox-i18n-fr"),
            display("thunderbird-i18n-fr"),
            display("firefox-i18n-fur"),
            display("thunderbird-i18n-fur"),
        ];
        let names_lower = rank_display_packages("fr", &mut packages, SearchNameKind::Literal);
        let grouped = group_langpacks("fr", packages, &names_lower, SearchNameKind::Literal);
        let rows: Vec<_> = grouped
            .iter()
            .map(|pkg| (pkg.name.as_str(), pkg.extra_language_packs))
            .collect();
        assert_eq!(rows, [("firefox-i18n-fr", 1), ("thunderbird-i18n-fr", 1)]);
    }

    #[test]
    fn explicit_langpack_query_keeps_its_row() {
        let packages = vec![
            display("firefox"),
            display("firefox-i18n-af"),
            display("firefox-i18n-an"),
        ];
        let grouped =
            group_langpacks_for_test("firefox-i18n-af", packages, SearchNameKind::Literal);
        let names: Vec<&str> = grouped.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(names, ["firefox", "firefox-i18n-af", "firefox-i18n-an"]);
        assert!(grouped.iter().all(|pkg| pkg.extra_language_packs == 0));
    }

    #[test]
    fn explicit_rpm_langpack_basename_keeps_each_architecture_selectable() {
        let rows = fedora_presentation(
            "APP-i18n-fr",
            vec![
                display("app-i18n-fr.x86_64"),
                display("app-i18n-fr.i686"),
                display("app-i18n-es.noarch"),
            ],
            false,
            2,
        );
        let entries = picker_entries(&rows);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "app-i18n-fr.i686");
        assert_eq!(entries[1].0, "app-i18n-fr.x86_64");
        assert!(rows.iter().all(|pkg| pkg.extra_language_packs == 0));
    }

    #[test]
    fn json_presentation_keeps_real_package_names() {
        let packages = vec![
            display("firefox"),
            display("firefox-developer-edition-i18n-af"),
            display("firefox-developer-edition-i18n-an"),
            display("firefox-developer-edition-i18n-ar"),
        ];
        let json = present_search_results("firefox", packages, true, 50, Backend::Arch);
        let names: Vec<&str> = json.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(names[0], "firefox");
        assert!(names.contains(&"firefox-developer-edition-i18n-af"));
        assert!(names.contains(&"firefox-developer-edition-i18n-an"));
        assert!(names.iter().all(|name| !name.contains("language packs")));

        let human = present_search_results(
            "firefox",
            vec![
                display("firefox"),
                display("firefox-developer-edition-i18n-af"),
                display("firefox-developer-edition-i18n-an"),
                display("firefox-developer-edition-i18n-ar"),
            ],
            false,
            50,
            Backend::Arch,
        );
        assert_eq!(human.len(), 2);
        assert_eq!(human[1].name, "firefox-developer-edition-i18n-af");
        assert!(format_package(&human[1]).contains("(+2 language packs)"));
    }

    #[test]
    #[cfg(feature = "arch")]
    fn test_display_package_from_package() {
        let pkg = Package {
            name: "firefox".to_string(),
            version: crate::package_managers::types::Version::from(
                "123.0-1".parse::<alpm_types::FullVersion>().unwrap(),
            ),
            description: "Fast web browser".to_string(),
            source: crate::core::PackageSource::Official,
            installed: false,
        };

        let display = DisplayPackage::from_package(pkg);
        assert_eq!(display.name, "firefox");
        assert_eq!(display.version, "123.0-1");
        assert_eq!(display.description, "Fast web browser");
        assert_eq!(display.source, "Official");
        assert_eq!(
            serde_json::to_value(&display).expect("serialize search result"),
            serde_json::json!({
                "name": "firefox",
                "version": "123.0-1",
                "description": "Fast web browser",
                "source": "Official",
            })
        );
    }

    #[test]
    fn test_format_package_aur() {
        let pkg = DisplayPackage {
            name: "yay".to_string(),
            version: "12.0.0".to_string(),
            description: "AUR helper".to_string(),
            source: "AUR".to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        };

        let formatted = format_package(&pkg);
        assert!(formatted.contains("yay"));
        assert!(formatted.contains("12.0.0"));
        assert!(formatted.contains("AUR"));
    }

    #[test]
    fn aur_popularity_is_not_rendered_as_a_percentage() {
        #[cfg(feature = "arch")]
        let package = DisplayPackage::from_aur_detail(
            serde_json::from_value(serde_json::json!({
                "Name": "yay",
                "Version": "12.0.0",
                "Description": "AUR helper",
                "NumVotes": 10,
                "Popularity": 0.73,
                "FirstSubmitted": 1,
                "LastModified": 2
            }))
            .expect("AUR RPC fixture"),
        );
        #[cfg(not(feature = "arch"))]
        let package = DisplayPackage {
            name: "yay".to_string(),
            version: "12.0.0".to_string(),
            description: "AUR helper".to_string(),
            source: "AUR".to_string(),
            votes: Some(10),
            popularity: Some(0.73),
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        };
        let formatted = format_package(&package);
        assert!(formatted.contains("0.7"));
        assert!(!formatted.contains("0.7%"));
    }

    #[test]
    fn test_format_package_official() {
        let pkg = DisplayPackage {
            name: "pacman".to_string(),
            version: "6.0.0".to_string(),
            description: "Package manager".to_string(),
            source: "core".to_string(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        };

        let formatted = format_package(&pkg);
        assert!(formatted.contains("pacman"));
        assert!(formatted.contains("6.0.0"));
        assert!(formatted.contains("core"));
    }

    #[tokio::test]
    async fn test_search_query_too_long() {
        let long_query = "a".repeat(101);
        let result = search_internal(&long_query, false, false, false, 50).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Search query too long")
        );
    }

    #[tokio::test]
    async fn test_search_query_control_chars() {
        let result = search_internal("test\x00query", false, false, false, 50).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("invalid characters")
        );
    }

    #[tokio::test]
    async fn test_search_query_path_traversal() {
        let result = search_internal("../etc/passwd", false, false, false, 50).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("path traversal"));
    }

    #[tokio::test]
    async fn test_search_query_shell_metacharacters() {
        let result = search_internal("test;rm -rf", false, false, false, 50).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("shell metacharacters")
        );
    }

    #[test]
    fn test_search_sync_cli_validation() {
        assert!(!search_sync_cli("a".repeat(101).as_str(), false, true).unwrap());

        assert!(!search_sync_cli("test\x00query", false, true).unwrap());

        assert!(!search_sync_cli("../passwd", false, true).unwrap());

        assert!(!search_sync_cli("test;ls", false, true).unwrap());
    }

    #[test]
    fn combined_arch_search_explains_the_aur_minimum_before_querying() -> Result<()> {
        let error = should_search_aur("x", Backend::Arch, false)
            .expect_err("the AUR does not support a single-byte query");
        assert!(error.to_string().contains("--no-aur"));
        assert!(format!("{error:#}").contains("at least 2 non-whitespace bytes"));
        assert!(validate_search_query("x").is_ok());
        assert!(!should_search_aur("x", Backend::Arch, true)?);
        assert!(!should_search_aur("x", Backend::Debian, false)?);
        assert!(should_search_aur("é", Backend::Arch, false)?);
        Ok(())
    }

    #[cfg(feature = "arch")]
    #[test]
    fn native_arch_search_reads_the_local_aur_catalog() -> Result<()> {
        const TEST: &str =
            "cli::packages::search::tests::native_arch_search_reads_the_local_aur_catalog";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        anyhow::ensure!(
            !crate::core::is_root(),
            "search fixture requires an ordinary user"
        );
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("root");
        let database = root.join("var/lib/pacman");
        std::fs::create_dir_all(database.join("local"))?;
        std::fs::create_dir(database.join("sync"))?;
        std::fs::write(database.join("local/ALPM_DB_VERSION"), "9\n")?;
        let pacman = fixture.path().join("pacman.conf");
        std::fs::write(&pacman, "[options]\nSigLevel = Never\n[fixture]\n")?;
        let repository = std::fs::File::create(database.join("sync/fixture.db"))?;
        let mut official = tar::Builder::new(flate2::write::GzEncoder::new(
            repository,
            flate2::Compression::fast(),
        ));
        let descriptor = b"%NAME%\nomg-search-fixture-official\n\n%VERSION%\n1-1\n\n%DESC%\nOfficial search fixture\n\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(descriptor.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let path = "omg-search-fixture-official-1-1/desc";
        official.append_data(&mut header, path, &descriptor[..])?;
        official.into_inner()?.finish()?;
        let cache = fixture.path().join("cache");
        let settings_dir = fixture.path().join("config");
        let data = fixture.path().join("data");
        let socket = fixture.path().join("absent.sock");
        crate::core::paths::set_test_overrides(Some(root), Some(database));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_TEST_DISTRO", None),
                ("OMG_PACMAN_CONF", Some(pacman.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                ("OMG_CONFIG_DIR", Some(settings_dir.as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
            ],
            || -> Result<()> {
                assert_eq!(crate::package_managers::resolve_backend()?, Backend::Arch);
                let mut settings = crate::config::Settings::default();
                settings.aur.use_metadata_archive = true;
                settings.aur.metadata_cache_ttl_secs = 3600;
                settings.save()?;
                let config = crate::config::Settings::config_path()?;
                let archive = fixture.path().join("metadata.json.gz");
                let metadata = br#"[{"Name":"omg-search-fixture","Version":"2-1","Description":"Local AUR result","Maintainer":null,"NumVotes":0,"Popularity":0.0,"OutOfDate":null,"LastModified":1}]"#;
                let file = std::fs::File::create(&archive)?;
                let mut compressed =
                    flate2::write::GzEncoder::new(file, flate2::Compression::fast());
                compressed.write_all(metadata)?;
                compressed.finish()?;
                crate::package_managers::aur_metadata::publish_test_metadata(&archive)?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async {
                    let matches = super::search_aur_packages("omg-search-fixture", false).await?;
                    assert_eq!(matches.len(), 1);
                    assert_eq!(matches[0].name, "omg-search-fixture");
                    assert_eq!(matches[0].version, "2-1");
                    super::search_with_json("omg-search-fixture", false, true, false, 10).await?;
                    super::search_with_json("x", false, true, true, 10).await?;

                    // Both backends read this file. Keep its TOML valid and
                    // make only the AUR settings invalid.
                    std::fs::write(config, "[aur]\nmetadata_cache_ttl_secs = 604801\n")?;
                    crate::package_managers::alpm_direct::clear_alpm_cache();
                    let error = super::search_aur_packages("omg-search-fixture", false)
                        .await
                        .err()
                        .context("invalid AUR cache lifetime was accepted")?;
                    assert!(format!("{error:#}").contains("metadata_cache_ttl_secs too large"));
                    let (source, count) =
                        super::search_official_packages("omg-search-fixture", 10).await?;
                    assert_eq!(count, 1);
                    assert_eq!(source[0].name, "omg-search-fixture-official");
                    super::search_with_json("omg-search-fixture", false, true, false, 10).await?;
                    let error =
                        super::search_with_json("omg-unmatched-fixture", false, true, false, 10)
                            .await
                            .expect_err(
                                "an AUR failure without an official result must fail the search",
                            );
                    assert!(error.to_string().contains("Failed to search AUR packages"));
                    Ok(())
                })
            },
        )
    }

    #[test]
    fn fedora_search_parity_cli_native_literal_rows_are_the_expected_prefix() {
        use crate::daemon::index::search_parity_fixture::{EXPECTED, RECORDS};
        let packages = RECORDS
            .iter()
            .rev()
            .map(|&(name, version, description)| DisplayPackage {
                name: name.into(),
                version: version.into(),
                description: description.into(),
                source: "Official".into(),
                votes: None,
                popularity: None,
                maintainer: None,
                out_of_date: None,
                extra_language_packs: 0,
            })
            .collect();
        let actual = present_search_results("tree", packages, true, 20, Backend::Fedora);
        assert_eq!(actual.len(), 20);
        for (row, &(name, version, description)) in actual.iter().zip(EXPECTED) {
            assert_eq!(
                (&*row.name, &*row.version, &*row.description),
                (name, version, description)
            );
            assert_eq!(row.source, "DNF");
        }
    }

    #[test]
    fn fedora_search_parity_cli_description_witness_precedes_language_packs() {
        let mut packages: Vec<_> = (0..1200)
            .rev()
            .map(|i| DisplayPackage {
                name: format!("zzztree-i18n-aa{i:04}.noarch"),
                version: "1".into(),
                description: "name substring".into(),
                source: "Official".into(),
                votes: None,
                popularity: None,
                maintainer: None,
                out_of_date: None,
                extra_language_packs: 0,
            })
            .collect();
        packages.push(DisplayPackage {
            name: "t-r-e-e.noarch".into(),
            version: "7:8-9.fc44".into(),
            description: "tree viewer from description".into(),
            source: "Official".into(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        });
        let actual = present_search_results("tree", packages, true, 1000, Backend::Fedora);
        assert_eq!(actual.len(), 1000);
        assert_eq!(
            (
                &*actual[0].name,
                &*actual[0].version,
                &*actual[0].description
            ),
            (
                "t-r-e-e.noarch",
                "7:8-9.fc44",
                "tree viewer from description"
            )
        );
        for (i, row) in actual.iter().skip(1).enumerate() {
            assert_eq!(row.name, format!("zzztree-i18n-aa{i:04}.noarch"));
        }
    }

    struct FailAfterWrites {
        remaining_ok: usize,
    }

    impl Write for FailAfterWrites {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.remaining_ok == 0 {
                return Err(std::io::Error::other("write failed"));
            }
            self.remaining_ok -= 1;
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    #[serial_test::serial]
    fn picker_show_info_and_write_search_results_remaining_error_are_covered() {
        let pkg = DisplayPackage {
            name: "git".into(),
            version: "2.45.0".into(),
            description: "Version control".into(),
            source: "Official".into(),
            votes: None,
            popularity: None,
            maintainer: None,
            out_of_date: None,
            extra_language_packs: 0,
        };
        let dir = tempfile::tempdir().expect("search tempdir");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("search picker runtime");
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_DISABLE_DAEMON", Some("1")),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_DATA_DIR", Some(dir.path().to_str().expect("utf8"))),
            ],
            || {
                rt.block_on(run_picker_and_show_info(
                    true,
                    std::slice::from_ref(&pkg),
                    |entries| Ok(entries.first().map(|(name, _)| name.clone())),
                ))
                .expect("picked package info succeeds in mock mode");
            },
        );
        for remaining_ok in 0..8 {
            let mut writer = FailAfterWrites { remaining_ok };
            let _ = write_search_results(&mut writer, "git", std::slice::from_ref(&pkg), 10);
            writer.flush().expect("flush");
        }
    }
}
