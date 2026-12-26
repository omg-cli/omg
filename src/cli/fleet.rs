//! `omg fleet` - Multi-machine fleet management (Enterprise)

use crate::cli::components::Components;
use crate::cli::style::sanitize_terminal_text;
use crate::cli::tea::Cmd;
use crate::cli::{CliContext, FleetCommands, LocalCommandRunner};
use crate::core::license;
use anyhow::Result;

impl LocalCommandRunner for FleetCommands {
    async fn execute(&self, ctx: &CliContext) -> Result<()> {
        match self {
            FleetCommands::Status => status(ctx).await,
        }
    }
}

/// Show fleet status
pub async fn status(ctx: &CliContext) -> Result<()> {
    status_with(ctx, license::fetch_team_members()).await
}

async fn status_with(
    ctx: &CliContext,
    members: impl std::future::Future<Output = Result<Vec<license::TeamMember>>>,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    let members = members.await?;
    if ctx.json {
        let now = jiff::Timestamp::now().as_second();
        let body = serde_json::to_string_pretty(&fleet_status_json(&members, now))?;
        println!("{body}");
        return Ok(());
    }
    execute_cmd(fleet_status_view(&members))
}

fn fleet_status_json(members: &[license::TeamMember], now: i64) -> serde_json::Value {
    let total_machines = members.len();
    let active_machines = members.iter().filter(|m| m.is_active).count();
    let online_machines = members
        .iter()
        .filter(|m| online_in_last_day(&m.last_seen_at, now))
        .count();
    serde_json::json!({
        "total_machines": total_machines,
        "online_machines": online_machines,
        "active_machines": active_machines,
        "inactive_machines": total_machines.saturating_sub(active_machines),
        "members": members,
    })
}

fn fleet_status_view(members: &[license::TeamMember]) -> Cmd<()> {
    let total_machines = members.len();
    let now = jiff::Timestamp::now().as_second();
    let (active_machines, machine_list) = active_machine_list(members);
    let online_machines = members
        .iter()
        .filter(|m| online_in_last_day(&m.last_seen_at, now))
        .count();

    let online_pct = if total_machines > 0 {
        (online_machines as f32 / total_machines as f32) * 100.0
    } else {
        0.0
    };

    let health_bar = generate_health_bar(online_pct);

    // "inactive" is a roster flag, not an offline state.
    let status_items = vec![
        ("Total Machines", total_machines.to_string()),
        (
            "Online (24h)",
            format!("{}% {}", online_pct as u32, health_bar),
        ),
        ("Active", active_machines.to_string()),
        (
            "Inactive",
            total_machines.saturating_sub(active_machines).to_string(),
        ),
    ];

    Cmd::batch([
        Cmd::header(
            "Fleet Status",
            format!("{total_machines} machine(s) in fleet"),
        ),
        Cmd::spacer(),
        Components::status_summary(status_items),
        if machine_list.is_empty() {
            Cmd::none()
        } else {
            Cmd::batch([Cmd::spacer(), Cmd::card("Active Machines", machine_list)])
        },
        Cmd::spacer(),
        Cmd::println("Manage your fleet at: https://getomg.dev"),
    ])
}

fn online_in_last_day(last_seen: &str, now: i64) -> bool {
    crate::cli::parse_timestamp_opt(last_seen)
        .is_some_and(|ts| (0..86_400).contains(&now.saturating_sub(ts)))
}

fn active_machine_list(members: &[license::TeamMember]) -> (usize, Vec<String>) {
    let mut active = members.iter().filter(|m| m.is_active);
    let mut rows = Vec::new();
    for m in active.by_ref().take(10) {
        let hostname = sanitize_terminal_text(m.hostname.as_deref().unwrap_or(&m.machine_id));
        let os = sanitize_terminal_text(m.os.as_deref().unwrap_or("unknown"));
        let ver = sanitize_terminal_text(m.omg_version.as_deref().unwrap_or("?"));
        rows.push(format!("💻 {hostname:<20} {os:<10} v{ver}"));
    }
    let remaining = active.count();
    let total = rows.len() + remaining;
    if remaining > 0 {
        rows.push(format!("... and {remaining} more"));
    }
    (total, rows)
}

fn generate_health_bar(pct: f32) -> String {
    let filled = ((pct / 10.0).round() as usize).min(10);
    let empty = 10 - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::tea::{Cmd, View};

    #[test]
    fn online_window_excludes_future_and_day_old_timestamps() {
        let now = 86_400;
        assert!(!online_in_last_day("1970-01-01T00:00:00Z", now));
        assert!(online_in_last_day("1970-01-01T00:00:01Z", now));
        assert!(online_in_last_day("1970-01-02T00:00:00Z", now));
        assert!(!online_in_last_day("1970-01-02T00:00:01Z", now));
    }

    #[test]
    fn empty_fleet_has_a_management_link_on_the_canonical_site() {
        let view = super::fleet_status_view(&[]);
        assert!(matches!(
            view,
            Cmd::Batch(commands) if matches!(
                commands.last(),
                Some(Cmd::View(View::PrintLn(line))) if line == "Manage your fleet at: https://getomg.dev"
            )
        ));
    }

    #[test]
    fn active_machine_overflow_excludes_inactive_members() {
        let members: Vec<_> = (0..24)
            .map(|i| license::TeamMember {
                machine_id: format!("host-{i}\n"),
                hostname: None,
                os: Some("Linux\x1b".into()),
                arch: None,
                omg_version: Some("1\r".into()),
                last_seen_at: String::new(),
                is_active: i % 2 == 1,
            })
            .collect();
        let (total, rows) = active_machine_list(&members);
        assert_eq!(total, 12);
        assert_eq!(rows.len(), 11);
        assert!(rows[0].starts_with("💻 host-1 "));
        assert!(rows[9].starts_with("💻 host-19 "));
        assert_eq!(rows[10], "... and 2 more");
        assert!(rows.iter().all(|row| !row.chars().any(char::is_control)));

        let json = fleet_status_json(&members, 86_400);
        assert_eq!(json["total_machines"], 24);
        assert_eq!(json["active_machines"], 12);
        assert_eq!(json["inactive_machines"], 12);
        assert_eq!(json["online_machines"], 0);
    }

    #[test]
    #[serial_test::serial]
    fn status_and_status_with_cover_json_human_and_unlinked_paths() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(status_with(&CliContext { json: true }, async {
            Ok(Vec::new())
        }))
        .expect("json fleet status");
        rt.block_on(status_with(&CliContext { json: false }, async {
            Ok(Vec::new())
        }))
        .expect("human fleet status");

        let dir = tempfile::tempdir().expect("tempdir");
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                assert!(rt.block_on(status(&CliContext { json: false })).is_err());
            },
        );
    }
}
