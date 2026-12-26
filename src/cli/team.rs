//! Team collaboration CLI commands

use crate::cli::components::Components;
use crate::cli::style::sanitize_terminal_text;
use crate::cli::tea::Cmd;
use crate::cli::{
    CliContext, GoldenPathCommands, LocalCommandRunner, TeamCommands, TeamRoleCommands,
};
use anyhow::{Context, Result};

use crate::cli::packages::execute_cmd;
use crate::core::env::team::TeamWorkspace;
use crate::core::license;

/// Open the team workspace for the current directory, or fail with guidance.
fn open_team_workspace() -> Result<TeamWorkspace> {
    let cwd = std::env::current_dir().context("Failed to determine current directory")?;
    let workspace = TeamWorkspace::new(&cwd)?;
    if !workspace.is_team_workspace() {
        anyhow::bail!("Not a team workspace\n💡 Run 'omg team init <team-id>' first");
    }
    Ok(workspace)
}

/// Whether a member's last-seen timestamp falls within the active window.
fn recently_active(last_seen: Option<i64>, now: i64) -> bool {
    const ONE_HOUR: i64 = 3600;
    last_seen.is_some_and(|ts| (0..ONE_HOUR).contains(&now.saturating_sub(ts)))
}

/// First `len` characters of a string, safe on any input (no panics on
/// multi-byte boundaries).
fn prefix(s: &str, len: usize) -> String {
    s.chars().take(len).collect()
}

impl LocalCommandRunner for TeamCommands {
    async fn execute(&self, ctx: &CliContext) -> Result<()> {
        match self {
            TeamCommands::Init { team_id, name } => init(team_id, name.as_deref(), ctx),
            TeamCommands::Join { url } => join(url, ctx).await,
            TeamCommands::Status => status(ctx).await,
            TeamCommands::Push => push(ctx).await,
            TeamCommands::Pull => pull(ctx).await,
            TeamCommands::Members => members(ctx).await,
            TeamCommands::Dashboard => dashboard(ctx).await,
            TeamCommands::Roles { command } => match command {
                TeamRoleCommands::List => roles::list(ctx),
            },
            TeamCommands::GoldenPath { command } => match command {
                GoldenPathCommands::Create {
                    name,
                    node,
                    python,
                    packages,
                } => golden_path::create(
                    name,
                    node.as_deref(),
                    python.as_deref(),
                    packages.as_deref(),
                    ctx,
                ),
                GoldenPathCommands::List => golden_path::list(ctx),
                GoldenPathCommands::Delete { name } => golden_path::delete(name, ctx),
            },
            TeamCommands::Compliance { export, enforce } => {
                compliance(export.as_deref(), *enforce, ctx)
            }
            TeamCommands::Activity { days } => activity(*days, ctx).await,
        }
    }
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Initialize a new team workspace
fn validate_team_id(team_id: &str) -> Result<()> {
    anyhow::ensure!(
        !team_id.is_empty()
            && team_id.len() <= 128
            && !team_id.starts_with('-')
            && !team_id.starts_with('/')
            && !team_id.ends_with('/')
            && !team_id.contains("//")
            && team_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_')),
        "Invalid team ID: {}",
        sanitize_terminal_text(team_id)
    );
    Ok(())
}

fn validate_team_remote(remote_url: &str) -> Result<()> {
    let url = reqwest::Url::parse(remote_url).context("Invalid remote URL")?;
    anyhow::ensure!(
        url.scheme() == "https" && url.host_str() == Some("gist.github.com"),
        "Team remotes must be HTTPS gist.github.com URLs"
    );
    anyhow::ensure!(
        url.path_segments()
            .into_iter()
            .flatten()
            .any(|segment| !segment.is_empty()),
        "Team remote URL must include a Gist ID"
    );
    Ok(())
}

/// Initialize a new team workspace.
pub fn init(team_id: &str, name: Option<&str>, _ctx: &CliContext) -> Result<()> {
    // SECURITY: Validate team_id
    if let Err(error) = validate_team_id(team_id) {
        return execute_cmd(Components::error_with_suggestion(
            error.to_string(),
            "Team IDs must be alphanumeric with /, -, or _ allowed",
        ));
    }
    if let Some(n) = name
        && (n.len() > 128
            || n.chars()
                .any(|c| !crate::cli::style::terminal_character_allowed(c)))
    {
        anyhow::bail!("Invalid team name (too long or contains control characters)");
    }

    let cwd = std::env::current_dir()?;
    let mut workspace = TeamWorkspace::new(&cwd)?;

    let display_name = name.unwrap_or(team_id);

    execute_cmd(Components::loading("Initializing team workspace..."))?;

    workspace.init(team_id, display_name)?;

    let safe_display_name = sanitize_terminal_text(display_name);
    execute_cmd(Cmd::batch([
        Cmd::success("Team workspace initialized!"),
        Components::kv_list(
            Some("Team Details"),
            vec![("Team ID", team_id), ("Name", safe_display_name.as_str())],
        ),
        Cmd::spacer(),
        Cmd::header("Next Steps", ""),
        Cmd::println("  1. Run 'omg env capture' to capture your environment"),
        Cmd::println("  2. Commit 'omg.lock' to your repo"),
        Cmd::println("  3. Teammates run 'omg team pull' to sync"),
    ]))?;

    Ok(())
}

/// Join an existing team by setting remote URL
pub async fn join(remote_url: &str, _ctx: &CliContext) -> Result<()> {
    // SECURITY: Basic URL validation
    if !remote_url.starts_with("https://") {
        anyhow::bail!("Only HTTPS URLs allowed for security\n💡 Use https:// instead of http://");
    }
    if remote_url.len() > 1024 || remote_url.chars().any(char::is_control) {
        anyhow::bail!("Invalid remote URL");
    }
    validate_team_remote(remote_url)?;

    let cwd = std::env::current_dir()?;
    let mut workspace = TeamWorkspace::new(&cwd)?;

    if !workspace.is_team_workspace() {
        // Auto-init if not a team workspace
        let team_id = extract_team_id(remote_url);
        validate_team_id(&team_id)?;
        workspace.init(&team_id, &team_id)?;
    }

    execute_cmd(Components::loading("Joining team..."))?;

    workspace.join(remote_url)?;

    // Pull the team lock
    let in_sync = workspace.pull().await?;

    if in_sync {
        execute_cmd(Cmd::batch([
            Cmd::success("Joined team successfully!"),
            Components::status_summary(vec![("Status", "In sync")]),
        ]))?;
    } else {
        execute_cmd(Cmd::batch([
            Cmd::success("Joined team successfully!"),
            Cmd::warning("Drift detected"),
            Cmd::info("Run 'omg env check' to see differences"),
        ]))?;
    }

    Ok(())
}

/// Show team status
pub async fn status(ctx: &CliContext) -> Result<()> {
    let workspace = open_team_workspace()?;

    let team_status = workspace.update_status().await?;
    render_team_status(&team_status, ctx.json)
}

fn render_team_status(team_status: &crate::core::env::team::TeamStatus, json: bool) -> Result<()> {
    if json {
        return print_json(&serde_json::json!({
            "team_id": team_status.config.team_id,
            "name": team_status.config.name,
            "remote_url": team_status.config.remote_url.as_deref().map(crate::core::http::redact_url),
            "lock_hash": team_status.lock_hash,
            "in_sync_count": team_status.in_sync_count(),
            "member_count": team_status.members.len(),
        }));
    }

    let mut details = vec![format!(
        "Team: {} ({})",
        sanitize_terminal_text(&team_status.config.name),
        sanitize_terminal_text(&team_status.config.team_id)
    )];

    if let Some(ref url) = team_status.config.remote_url {
        details.push(format!(
            "Remote: {}",
            sanitize_terminal_text(&crate::core::http::redact_url(url))
        ));
    }

    details.push(format!(
        "Lock hash: {}",
        if team_status.lock_hash.is_empty() {
            "none".to_string()
        } else {
            format!(
                "{}...",
                prefix(&sanitize_terminal_text(&team_status.lock_hash), 12)
            )
        }
    ));

    let mut member_list = vec![];
    for member in &team_status.members {
        let status_icon = if member.in_sync { "✓" } else { "⚠" };
        member_list.push(format!(
            "{} {} - {}",
            status_icon,
            sanitize_terminal_text(&member.name),
            if member.in_sync {
                "in sync"
            } else {
                "drift detected"
            }
        ));
    }

    execute_cmd(Cmd::batch([
        Cmd::header(
            "Team Status",
            format!(
                "{}/{} members in sync",
                team_status.in_sync_count(),
                team_status.members.len()
            ),
        ),
        Cmd::spacer(),
        Cmd::card("Team Information", details),
        Cmd::spacer(),
        Cmd::card("Members", member_list),
    ]))?;

    Ok(())
}

/// Push local environment to team lock
pub async fn push(_ctx: &CliContext) -> Result<()> {
    let workspace = open_team_workspace()?;

    execute_cmd(Components::loading("Pushing environment to team lock..."))?;

    workspace.push().await?;

    execute_cmd(Cmd::batch([
        Cmd::success("Team lock updated!"),
        Cmd::info("Don't forget to commit and push omg.lock to share with teammates"),
    ]))?;

    Ok(())
}

/// Pull team lock and check for drift
pub async fn pull(_ctx: &CliContext) -> Result<()> {
    let workspace = open_team_workspace()?;

    execute_cmd(Components::loading("Pulling team lock..."))?;

    let in_sync = workspace.pull().await?;

    if in_sync {
        execute_cmd(Components::complete("Environment is in sync with team!"))?;
        Ok(())
    } else {
        execute_cmd(Cmd::batch([
            Cmd::warning("Environment drift detected!"),
            Cmd::info("Run 'omg env check' to see differences"),
        ]))?;
        anyhow::bail!("Environment drift detected")
    }
}

fn format_member_rows(members: &[license::TeamMember], now: i64) -> (Vec<String>, usize) {
    let mut member_list = Vec::with_capacity(members.len() * 3);
    let mut active_count = 0usize;
    for member in members {
        let last_seen_ts = crate::cli::parse_timestamp_opt(&member.last_seen_at);
        let is_active = recently_active(last_seen_ts, now);
        active_count += usize::from(is_active);

        let activity_icon = if is_active { "●" } else { "○" };
        let hostname = member.hostname.as_deref().unwrap_or(&member.machine_id);
        let last_sync =
            last_seen_ts.map_or_else(|| "unknown".to_string(), crate::cli::format_short_timestamp);
        let platform = format!(
            "{} {}",
            sanitize_terminal_text(member.os.as_deref().unwrap_or("unknown")),
            sanitize_terminal_text(member.arch.as_deref().unwrap_or(""))
        );

        member_list.push(format!(
            "{} {} ({})",
            activity_icon,
            sanitize_terminal_text(hostname),
            prefix(&sanitize_terminal_text(&member.machine_id), 8)
        ));
        member_list.push(format!("  Last active: {last_sync}"));
        member_list.push(format!("  Platform: {platform}"));
    }
    (member_list, active_count)
}

/// List team members
pub async fn members(ctx: &CliContext) -> Result<()> {
    members_with(license::fetch_team_members(), ctx.json).await
}

async fn members_with(
    fetch: impl std::future::Future<Output = Result<Vec<license::TeamMember>>>,
    json: bool,
) -> Result<()> {
    let members = fetch.await?;

    if json {
        return print_json(&members);
    }

    if members.is_empty() {
        execute_cmd(Cmd::batch([
            Cmd::header("Team Members", "No members found"),
            Cmd::spacer(),
            Cmd::info(
                "Team members appear here after machines link with `omg account link --token-stdin`",
            ),
        ]))?;
        return Ok(());
    }

    let (member_list, active_count) =
        format_member_rows(&members, jiff::Timestamp::now().as_second());

    execute_cmd(Cmd::batch([
        Cmd::header(
            "Team Members",
            format!(
                "{} member(s), {} active in the last hour",
                members.len(),
                active_count
            ),
        ),
        Cmd::spacer(),
        Cmd::card("Members", member_list),
    ]))?;

    Ok(())
}

fn extract_team_id(url: &str) -> String {
    let Ok(url) = reqwest::Url::parse(url) else {
        return "team".to_string();
    };
    if url.host_str() != Some("gist.github.com") {
        return "team".to_string();
    }
    let id = url
        .path_segments()
        .into_iter()
        .flatten()
        .rev()
        .find(|segment| !segment.is_empty())
        .unwrap_or("team");
    format!("gist-{}", prefix(id, 8))
}

/// Interactive team dashboard (TUI)
pub async fn dashboard(_ctx: &CliContext) -> Result<()> {
    crate::cli::tui::run_with_tab(crate::cli::tui::app::Tab::Team).await
}

/// Manage team roles
pub mod roles {
    use super::{CliContext, Result, print_json};
    use crate::cli::packages::execute_cmd;
    use crate::cli::tea::Cmd;

    pub fn list(ctx: &CliContext) -> Result<()> {
        let roles = [
            ("admin", "Full access (push, policy, members)"),
            ("lead", "Can push to team lock, manage policies"),
            ("developer", "Can pull, cannot push without approval"),
            ("readonly", "Can only view status"),
        ];

        if ctx.json {
            let payload: Vec<_> = roles
                .iter()
                .map(|(name, description)| {
                    serde_json::json!({ "name": name, "description": description })
                })
                .collect();
            return print_json(&payload);
        }

        let role_list = roles
            .iter()
            .map(|(name, description)| format!("{name} - {description}"))
            .collect();

        execute_cmd(Cmd::batch([
            Cmd::header("Team Roles", "Available roles"),
            Cmd::spacer(),
            Cmd::card("Role Permissions", role_list),
        ]))?;

        Ok(())
    }
}

/// Manage golden path templates
pub mod golden_path {
    use super::{CliContext, Result, print_json};
    use crate::cli::components::Components;
    use crate::cli::packages::execute_cmd;
    use crate::cli::tea::Cmd;
    use crate::core::env::files::{self, Symlinks};
    use anyhow::Context as _;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    #[derive(Debug, Serialize, Deserialize)]
    pub struct GoldenPathTemplate {
        pub name: String,
        pub runtimes: BTreeMap<String, String>,
        pub packages: Vec<String>,
        pub created_at: i64,
    }

    #[derive(Debug, Serialize, Deserialize, Default)]
    pub struct GoldenPathConfig {
        pub templates: Vec<GoldenPathTemplate>,
    }

    impl GoldenPathConfig {
        fn path() -> std::path::PathBuf {
            crate::core::paths::config_dir().join("golden-paths.toml")
        }

        pub fn load() -> Result<Self> {
            Self::load_from(&Self::path())
        }

        pub(super) fn load_from(path: &std::path::Path) -> Result<Self> {
            match std::fs::symlink_metadata(path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Self::default());
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to inspect golden paths config: {}", path.display())
                    });
                }
            }
            let content = files::read_utf8(path, "golden paths config", Symlinks::Refuse)?;
            Ok(toml::from_str(&content)?)
        }

        pub fn save(&self) -> Result<()> {
            let path = Self::path();
            // Atomic replacement keeps a crash from truncating the template
            // store, matching the durability of other omg config writes.
            let content = toml::to_string_pretty(self)?;
            crate::core::safe_ops::atomic_write_file_sync(path, content)
        }
    }

    pub fn create(
        name: &str,
        node: Option<&str>,
        python: Option<&str>,
        packages: Option<&str>,
        _ctx: &CliContext,
    ) -> Result<()> {
        // SECURITY: Validate all inputs
        if name.is_empty()
            || name.starts_with('-')
            || name.chars().any(|c| !c.is_ascii_alphanumeric() && c != '-')
        {
            return execute_cmd(Components::error_with_suggestion(
                "Invalid template name (alphanumeric and hyphens only)",
                "Template names must be alphanumeric with hyphens only",
            ));
        }
        if let Some(v) = node
            && let Err(e) = crate::core::security::validate_runtime_version(v)
        {
            anyhow::bail!("Invalid Node version: {e}");
        }
        if let Some(v) = python
            && let Err(e) = crate::core::security::validate_runtime_version(v)
        {
            anyhow::bail!("Invalid Python version: {e}");
        }
        if let Some(p) = packages {
            for pkg in p.split(',') {
                if let Err(e) = crate::core::security::validate_package_name(pkg.trim()) {
                    anyhow::bail!("Invalid package name: {e}");
                }
            }
        }

        let mut config = GoldenPathConfig::load()?;

        let mut runtimes = BTreeMap::new();
        if let Some(v) = node {
            runtimes.insert("node".to_string(), v.to_string());
        }
        if let Some(v) = python {
            runtimes.insert("python".to_string(), v.to_string());
        }

        let package_list = packages
            .map(|p| p.split(',').map(|s| s.trim().to_string()).collect())
            .unwrap_or_default();

        let template = GoldenPathTemplate {
            name: name.to_string(),
            runtimes,
            packages: package_list,
            created_at: jiff::Timestamp::now().as_second(),
        };

        // Remove existing if same name
        config.templates.retain(|t| t.name != name);
        config.templates.push(template);
        config.save()?;

        let mut details = vec![format!("Template: {}", name)];
        if let Some(v) = node {
            details.push(format!("Node: {v}"));
        }
        if let Some(v) = python {
            details.push(format!("Python: {v}"));
        }
        if let Some(p) = packages {
            details.push(format!("Packages: {p}"));
        }

        execute_cmd(Cmd::batch([
            Cmd::success(format!("Golden path '{name}' created!")),
            Cmd::card("Template Details", details),
            Cmd::spacer(),
            Cmd::info("View saved templates with: omg team golden-path list"),
        ]))?;

        Ok(())
    }

    pub fn list(ctx: &CliContext) -> Result<()> {
        let config = GoldenPathConfig::load()?;

        if ctx.json {
            return print_json(&config.templates);
        }

        if config.templates.is_empty() {
            execute_cmd(Cmd::batch([
                Cmd::header("Golden Path Templates", "No custom templates"),
                Cmd::spacer(),
                Cmd::card(
                    "Default Templates",
                    vec![
                        "react-app - Node 20, React, ESLint, Prettier".to_string(),
                        "python-api - Python 3.12, FastAPI, pytest".to_string(),
                        "go-service - Go 1.21, standard layout".to_string(),
                    ],
                ),
                Cmd::spacer(),
                Cmd::info("Create new: omg team golden-path create <name>"),
            ]))?;
        } else {
            let mut template_list = vec![];
            for t in &config.templates {
                let runtimes = t
                    .runtimes
                    .keys()
                    .map(|k| crate::cli::style::sanitize_terminal_text(k))
                    .collect::<Vec<_>>()
                    .join(", ");
                template_list.push(format!(
                    "{} - runtimes: [{}], packages: {}",
                    crate::cli::style::sanitize_terminal_text(&t.name),
                    runtimes,
                    t.packages.len()
                ));
            }

            execute_cmd(Cmd::batch([
                Cmd::header(
                    "Golden Path Templates",
                    format!("{} custom template(s)", config.templates.len()),
                ),
                Cmd::spacer(),
                Cmd::card("Available Templates", template_list),
            ]))?;
        }

        Ok(())
    }

    pub fn delete(name: &str, _ctx: &CliContext) -> Result<()> {
        let mut config = GoldenPathConfig::load()?;
        let original_len = config.templates.len();
        config.templates.retain(|t| t.name != name);

        let safe_name = crate::cli::style::sanitize_terminal_text(name);
        if config.templates.len() < original_len {
            config.save()?;
            execute_cmd(Cmd::success(format!("Deleted template '{safe_name}'")))?;
        } else {
            execute_cmd(Cmd::warning(format!("Template '{safe_name}' not found")))?;
        }

        Ok(())
    }
}

/// Check compliance status.
///
/// Honest surface: this CLI has no local compliance-evaluation engine, so the
/// command reports exactly that instead of displaying fabricated scores.
pub fn compliance(export: Option<&str>, enforce: bool, ctx: &CliContext) -> Result<()> {
    if enforce {
        anyhow::bail!(
            "Compliance enforcement requested, but no local compliance evaluation engine \
             exists yet; refusing to report success without evaluation"
        );
    }

    if let Some(path) = export {
        anyhow::bail!(
            "No compliance data is available to export to '{path}'; \
             compliance evidence requires an evaluated report"
        );
    }

    if ctx.json {
        return print_json(&serde_json::json!({
            "status": "no_local_data",
            "message": "Compliance scoring is not computed locally; view evaluated results on the dashboard",
        }));
    }

    execute_cmd(Cmd::batch([
        Cmd::header("Compliance Status", "No local data"),
        Cmd::spacer(),
        Cmd::info(
            "Compliance scoring is not computed locally; \
             view evaluated results on the dashboard",
        ),
    ]))?;

    Ok(())
}

fn activity_rows(logs: &[license::AuditLogEntry], days: u32, now: i64) -> Vec<String> {
    let cutoff = now.saturating_sub(i64::from(days) * 86_400);
    logs.iter()
        .filter_map(|log| {
            let ts = crate::cli::parse_timestamp_opt(&log.created_at)?;
            if !(cutoff..=now).contains(&ts) {
                return None;
            }
            let timestamp = crate::cli::format_short_timestamp(ts);
            let action = sanitize_terminal_text(&log.action);
            let resource = sanitize_terminal_text(log.resource_type.as_deref().unwrap_or("-"));
            Some(format!("{timestamp} {action} ({resource})"))
        })
        .collect()
}

fn render_activity_cmd(logs: &[license::AuditLogEntry], days: u32, now: i64) -> Cmd<()> {
    let activity_list = activity_rows(logs, days, now);
    if activity_list.is_empty() {
        return Cmd::batch([
            Cmd::header(
                format!("Team Activity (last {days} days)"),
                "No recent activity",
            ),
            Cmd::spacer(),
        ]);
    }

    let event_count = activity_list.len();

    Cmd::batch([
        Cmd::header(
            format!("Team Activity (last {days} days)"),
            format!("{event_count} event(s)"),
        ),
        Cmd::spacer(),
        Cmd::card("Recent Activity", activity_list),
    ])
}

/// Show team activity stream
pub async fn activity(days: u32, ctx: &CliContext) -> Result<()> {
    activity_with(days, license::fetch_audit_logs(), ctx.json).await
}

async fn activity_with(
    days: u32,
    fetch: impl std::future::Future<Output = Result<Vec<license::AuditLogEntry>>>,
    json: bool,
) -> Result<()> {
    let logs = fetch.await?;
    let now = jiff::Timestamp::now().as_second();
    if json {
        return print_json(&serde_json::json!({
            "days": days,
            "events": activity_rows(&logs, days, now),
        }));
    }
    execute_cmd(render_activity_cmd(&logs, days, now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_members_must_have_been_seen_within_the_last_hour() {
        assert!(!recently_active(None, 3600));
        assert!(!recently_active(Some(0), 3600));
        assert!(recently_active(Some(1), 3600));
        assert!(recently_active(Some(3600), 3600));
        assert!(!recently_active(Some(3601), 3600));
    }

    #[test]
    fn activity_includes_window_endpoints_and_sanitizes_remote_fields() {
        let logs = [
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00Z",
            "invalid",
            "1970-01-02T00:00:00Z",
            "1970-01-02T00:00:01Z",
        ]
        .map(|ts| license::AuditLogEntry {
            created_at: ts.into(),
            action: "sync\n".into(),
            resource_type: Some("team\x1b".into()),
            resource_id: None,
            ip_address: None,
        });
        assert_eq!(
            activity_rows(&logs, 1, 86_400),
            [
                "1970-01-01 00:00 sync (team)",
                "1970-01-02 00:00 sync (team)",
            ]
        );
    }

    #[test]
    fn init_and_golden_path_create_return_err_on_invalid_inputs() {
        let ctx = CliContext { json: false };
        assert!(validate_team_id("acme/core_team-1").is_ok());
        assert!(validate_team_id("").is_err());
        assert!(validate_team_id("-flag").is_err());
        assert!(validate_team_id("/leading").is_err());
        assert!(validate_team_id("trailing/").is_err());
        assert!(validate_team_id("a//b").is_err());
        assert!(validate_team_id(&"a".repeat(129)).is_err());
        assert!(validate_team_remote("https://gist.github.com/alice/0123abcdef").is_ok());
        assert!(validate_team_remote("http://gist.github.com/alice/0123abcdef").is_err());
        assert!(validate_team_remote("https://gist.github.com/").is_err());
        assert!(init("bad team!", None, &ctx).is_err());
        assert!(golden_path::create("", None, None, None, &ctx).is_err());
        assert!(golden_path::create("-flag", None, None, None, &ctx).is_err());
        assert!(golden_path::create("bad name!", None, None, None, &ctx).is_err());
        assert!(
            golden_path::create("valid-tpl", None, Some("../bad"), None, &ctx)
                .expect_err("invalid python version must fail")
                .to_string()
                .contains("Invalid Python version")
        );
    }

    #[test]
    fn format_member_rows_and_render_activity_cover_active_empty_and_non_empty() {
        let members = vec![
            license::TeamMember {
                machine_id: "abcdef1234567890".into(),
                hostname: Some("workstation\x1b[31m".into()),
                os: Some("linux".into()),
                arch: Some("x86_64".into()),
                omg_version: Some("1.0.0".into()),
                last_seen_at: "1970-01-01T00:50:00Z".into(),
                is_active: true,
            },
            license::TeamMember {
                machine_id: "9876543210".into(),
                hostname: None,
                os: None,
                arch: None,
                omg_version: None,
                last_seen_at: "invalid".into(),
                is_active: false,
            },
        ];
        let (rows, active) = format_member_rows(&members, 3600);
        assert_eq!(active, 1);
        assert_eq!(rows.len(), 6);
        assert!(rows[0].contains("workstation[31m"));
        assert!(rows[5].contains("unknown"));

        let empty_cmd = render_activity_cmd(&[], 7, 86_400);
        assert!(matches!(empty_cmd, Cmd::Batch(_)));
        let log = license::AuditLogEntry {
            created_at: "1970-01-01T12:00:00Z".into(),
            action: "push".into(),
            resource_type: Some("lock".into()),
            resource_id: None,
            ip_address: None,
        };
        let populated_cmd = render_activity_cmd(&[log], 7, 86_400);
        assert!(matches!(populated_cmd, Cmd::Batch(_)));
    }

    #[tokio::test]
    async fn members_and_activity_with_cover_empty_and_populated_paths() {
        members_with(async { Ok(Vec::new()) }, false)
            .await
            .expect("empty members");
        let member = license::TeamMember {
            machine_id: "abcdef1234567890".into(),
            hostname: Some("devbox".into()),
            os: Some("linux".into()),
            arch: Some("x86_64".into()),
            omg_version: Some("1.0.0".into()),
            last_seen_at: "2026-01-01T00:00:00Z".into(),
            is_active: true,
        };
        members_with(async { Ok(vec![member.clone()]) }, false)
            .await
            .expect("populated members");
        members_with(async { Ok(vec![member]) }, true)
            .await
            .expect("json members");
        activity_with(7, async { Ok(Vec::new()) }, false)
            .await
            .expect("empty activity");
        activity_with(7, async { Ok(Vec::new()) }, true)
            .await
            .expect("json activity");

        let json_ctx = CliContext { json: true };
        roles::list(&json_ctx).expect("json roles");
        compliance(None, false, &json_ctx).expect("json compliance");
    }

    #[test]
    fn golden_path_config_load_from_handles_missing_valid_and_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("golden-paths.toml");
        assert!(
            golden_path::GoldenPathConfig::load_from(&missing)
                .expect("missing config defaults")
                .templates
                .is_empty()
        );

        let valid = dir.path().join("valid.toml");
        std::fs::write(
            &valid,
            "[[templates]]\nname = \"api\"\npackages = [\"git\"]\ncreated_at = 1\n[templates.runtimes]\nnode = \"20\"\n",
        )
        .expect("write config");
        let loaded = golden_path::GoldenPathConfig::load_from(&valid).expect("load valid");
        assert_eq!(loaded.templates.len(), 1);
        assert_eq!(
            loaded.templates[0].runtimes.get("node").map(String::as_str),
            Some("20")
        );

        let err = golden_path::GoldenPathConfig::load_from(&valid.join("golden-paths.toml"))
            .expect_err("path under regular file must fail inspection");
        assert!(
            err.to_string()
                .contains("Failed to inspect golden paths config")
        );

        #[cfg(unix)]
        {
            let link = dir.path().join("linked.toml");
            std::os::unix::fs::symlink(&valid, &link).expect("create symlink");
            let err = golden_path::GoldenPathConfig::load_from(&link)
                .expect_err("symlink config must be refused");
            assert!(err.to_string().contains("not a regular file"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn render_team_status_and_golden_path_list_cover_json_paths() {
        let status = crate::core::env::team::TeamStatus {
            format_version: 1,
            config: crate::core::env::team::TeamConfig {
                team_id: "acme/core".into(),
                name: "Core".into(),
                member_id: "alice".into(),
                remote_url: Some("https://gist.github.com/alice/0123abcd".into()),
                auto_push: false,
            },
            lock_hash: "abcdef1234567890".into(),
            members: vec![crate::core::env::team::TeamMember {
                id: "alice".into(),
                name: "Alice".into(),
                env_hash: "abcdef1234567890".into(),
                last_sync: 0,
                in_sync: true,
                drift_summary: None,
            }],
            updated_at: 0,
        };
        render_team_status(&status, true).expect("json team status");
        render_team_status(&status, false).expect("human team status");

        let dir = tempfile::tempdir().expect("tempdir");
        temp_env::with_var("OMG_CONFIG_DIR", Some(dir.path().as_os_str()), || {
            golden_path::list(&CliContext { json: true }).expect("json golden path list");
        });
    }
}
