//! `omg enterprise` - Enterprise features (reports, policies, compliance)

use crate::cli::components::Components;
use crate::cli::tea::Cmd;
use crate::cli::{CliContext, EnterpriseCommands, EnterprisePolicyCommands, LocalCommandRunner};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(test)]
use std::fs;
use std::path::Path;

use crate::cli::security::{
    create_safe_audit_export_dir, ensure_safe_audit_export_dir, spreadsheet_safe_cell,
};
use crate::core::license;
#[cfg(feature = "arch")]
use crate::core::security::policy::{
    LicenseClassification as LicenseCategory, assess_license_expression,
};

fn artifact_stamp() -> String {
    format!(
        "{}-{}",
        jiff::Timestamp::now().as_nanosecond(),
        std::process::id()
    )
}

impl LocalCommandRunner for EnterpriseCommands {
    async fn execute(&self, ctx: &CliContext) -> Result<()> {
        match self {
            EnterpriseCommands::Reports { report_type } => reports(report_type.as_str(), ctx).await,
            EnterpriseCommands::Policy { command } => match command {
                EnterprisePolicyCommands::Show { scope } => {
                    policy::show(scope.as_deref(), ctx).await
                }
            },
            EnterpriseCommands::AuditExport {
                framework,
                period,
                output,
            } => audit_export(framework.as_str(), period.as_deref(), output, ctx),
            EnterpriseCommands::LicenseScan { export } => {
                license_scan(export.as_ref().map(|value| value.as_str()), ctx)
            }
        }
    }
}

fn write_report_file(path: &Path, report: &Report) -> Result<()> {
    let content = serde_json::to_string_pretty(report)?;
    crate::core::safe_ops::atomic_write_file_sync_private(path, &content)
}

/// Generate executive reports
pub async fn reports(report_type: &str, ctx: &CliContext) -> Result<()> {
    reports_with(
        report_type,
        Path::new("."),
        license::fetch_team_members(),
        ctx.json,
    )
    .await
}

async fn reports_with(
    report_type: &str,
    output_dir: &Path,
    members: impl std::future::Future<Output = Result<Vec<license::TeamMember>>>,
    json: bool,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    if !json {
        let msg = format!("Generating {report_type} report...");
        execute_cmd(Components::loading(msg))?;
    }

    let report = generate_report_with(report_type, members).await?;
    let filename = format!("omg-report-{report_type}-{}.json", artifact_stamp());

    write_report_file(&output_dir.join(&filename), &report)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "file": filename,
                "report": report,
            }))?
        );
        return Ok(());
    }

    let report_sections = vec![
        "Observed fleet machine count".to_string(),
        "Validation failure count".to_string(),
        "Rate-limit event count".to_string(),
        "Security audit request count".to_string(),
    ];

    execute_cmd(Cmd::batch([
        Cmd::success(format!("Generated {filename}")),
        Cmd::spacer(),
        Components::kv_list(
            Some("Report Details"),
            vec![
                ("Type", report_type),
                ("Format", "json"),
                ("File", &filename),
            ],
        ),
        Cmd::spacer(),
        Cmd::card("Report Contents", report_sections),
    ]))?;

    Ok(())
}

/// Export audit evidence for compliance
pub fn audit_export(
    format: &str,
    period: Option<&str>,
    output: &str,
    ctx: &CliContext,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    if let Err(error) =
        crate::cli::security::validate_compliance_export_inputs(format, period, output)
    {
        anyhow::bail!("Invalid compliance export input: {error}");
    }
    let output_path = Path::new(output);
    ensure_safe_audit_export_dir(output_path)?;

    if !ctx.json {
        let msg = format!("Exporting {format} audit evidence...");
        execute_cmd(Components::loading(msg))?;
    }

    let period_str = period.unwrap_or("current");
    // Resolve every source before creating the export directory. An
    // unsupported backend must not leave a misleading empty evidence path.
    let (installed_csv, sbom_json) = generate_installed_package_artifacts()?;
    let files = vec![
        (
            "limitations.json",
            generate_audit_export_limitations(period_str)?,
        ),
        ("change-log.json", generate_change_log_json()?),
        ("policy-enforcement.json", generate_policy_json()?),
        ("installed-packages.csv", installed_csv),
        ("sbom-inventory.json", sbom_json),
    ];
    create_safe_audit_export_dir(output_path)?;

    let mut raw_file_list = vec![];
    let mut safe_file_list = vec![];
    for (filename, content) in &files {
        let path = Path::new(output).join(filename);
        // Inventory-bearing exports use the same owner-only writer as
        // `omg audit export`: contents must never inherit a permissive mode.
        crate::core::safe_ops::atomic_write_file_sync_private(&path, content)?;
        let displayed = path.display().to_string();
        safe_file_list.push(crate::cli::style::sanitize_terminal_text(&displayed));
        raw_file_list.push(displayed);
    }

    render_audit_export_result(
        format,
        period_str,
        output,
        &raw_file_list,
        safe_file_list,
        ctx.json,
    )
}

fn render_audit_export_result(
    format: &str,
    period_str: &str,
    output: &str,
    raw_file_list: &[String],
    safe_file_list: Vec<String>,
    json: bool,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    if json {
        let body = serde_json::to_string_pretty(&serde_json::json!({
            "framework": format,
            "period_label": period_str,
            "output": output,
            "files": raw_file_list,
        }))?;
        println!("{body}");
        return Ok(());
    }

    let safe_output = crate::cli::style::sanitize_terminal_text(output);
    execute_cmd(Cmd::batch([
        Cmd::success("Audit evidence exported"),
        Cmd::spacer(),
        Components::kv_list(
            Some("Export Details"),
            vec![
                ("Framework", format),
                ("Period label", period_str),
                ("Output", safe_output.as_str()),
            ],
        ),
        Cmd::spacer(),
        Cmd::card("Generated Files", safe_file_list),
        Cmd::spacer(),
        Cmd::warning(format!(
            "Current snapshots and up to {CHANGE_LOG_LIMIT} recent audit entries. The period label does not filter evidence."
        )),
    ]))?;

    Ok(())
}

fn serialize_license_export(scan: &LicenseScan, format: &str) -> Result<String> {
    if format.eq_ignore_ascii_case("csv") {
        generate_license_csv(scan)
    } else {
        Ok(serde_json::to_string_pretty(scan)?)
    }
}

fn license_export_filename(stamp: &str, format: &str) -> String {
    format!("license-scan-{stamp}.{}", format.to_ascii_lowercase())
}

fn render_license_scan_cmd(scan: LicenseScan, export_result: Cmd<()>) -> Cmd<()> {
    let license_inventory = license_inventory_rows(&scan);

    let mut violations = vec![];
    for violation in &scan.violations {
        violations.push(format!(
            "{} - {}",
            crate::cli::style::sanitize_terminal_text(&violation.package),
            crate::cli::style::sanitize_terminal_text(&violation.reason)
        ));
    }

    let safe_unknown: Vec<String> = scan
        .unknown
        .into_iter()
        .map(|pkg| crate::cli::style::sanitize_terminal_text(&pkg))
        .collect();

    Cmd::batch([
        Cmd::header(
            "License Compliance Scan",
            format!("{} total packages", scan.total),
        ),
        Cmd::spacer(),
        Components::limited_card("License Inventory", license_inventory, 20),
        Cmd::card(
            "Unresolved License Review",
            vec![format!(
                "{} unresolved assignments; {} packages without license metadata",
                scan.unresolved_review.len(),
                safe_unknown.len()
            )],
        ),
        if violations.is_empty() {
            Cmd::none()
        } else {
            Cmd::batch([
                Cmd::spacer(),
                Components::limited_card("Policy Violations", violations, 20),
            ])
        },
        if safe_unknown.is_empty() {
            Cmd::none()
        } else {
            Cmd::batch([
                Cmd::spacer(),
                Components::limited_card("Unknown Licenses", safe_unknown, 5),
            ])
        },
        export_result,
    ])
}

/// Scan for license compliance issues
pub fn license_scan(export: Option<&str>, ctx: &CliContext) -> Result<()> {
    if let Some(fmt) = export {
        // Only formats with real serializers are offered; 'spdx' previously
        // emitted JSON under an .spdx name, misrepresenting the artifact.
        if !matches!(fmt.to_lowercase().as_str(), "json" | "csv") {
            anyhow::bail!("Unsupported license export format '{fmt}'. Valid formats: json, csv");
        }
    }

    let scan = perform_license_scan()?;

    let exported_file = if let Some(format) = export {
        let filename = license_export_filename(&artifact_stamp(), format);
        let content = serialize_license_export(&scan, format)?;
        crate::core::safe_ops::atomic_write_file_sync_private(&filename, content)?;
        Some(filename)
    } else {
        None
    };

    render_license_scan_output(scan, exported_file, ctx.json)
}

fn render_license_scan_output(
    scan: LicenseScan,
    exported_file: Option<String>,
    json: bool,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    if json {
        #[derive(Serialize)]
        struct LicenseScanJson<'a> {
            #[serde(flatten)]
            scan: &'a LicenseScan,
            #[serde(skip_serializing_if = "Option::is_none")]
            exported_file: Option<&'a str>,
        }
        let body = serde_json::to_string_pretty(&LicenseScanJson {
            scan: &scan,
            exported_file: exported_file.as_deref(),
        })?;
        println!("{body}");
        return Ok(());
    }

    let export_result = match exported_file {
        Some(filename) => Cmd::batch([
            Cmd::spacer(),
            Cmd::success(format!("Exported to {filename}")),
        ]),
        None => Cmd::none(),
    };

    execute_cmd(render_license_scan_cmd(scan, export_result))
}

/// Enterprise policy management
pub mod policy {
    use super::{CliContext, Result, license};
    use crate::cli::packages::execute_cmd;
    use crate::cli::style::sanitize_terminal_text;
    use crate::cli::tea::Cmd;

    pub(super) fn format_policy_rows(
        policies: &[license::PolicyRule],
        scope: Option<&str>,
    ) -> Vec<String> {
        let mut policy_list = vec![];
        for p in policies {
            if let Some(s) = scope
                && p.scope != s
            {
                continue;
            }

            let enforced = if p.enforced { "Yes" } else { "No (Audit only)" };
            policy_list.push(format!(
                "{} (Scope: {}) - Enforced: {}",
                sanitize_terminal_text(&p.rule),
                sanitize_terminal_text(&p.scope),
                enforced
            ));
        }
        policy_list
    }

    pub async fn show(scope: Option<&str>, ctx: &CliContext) -> Result<()> {
        show_with(scope, ctx, license::fetch_policies()).await
    }

    pub(super) async fn show_with(
        scope: Option<&str>,
        ctx: &CliContext,
        policies: impl std::future::Future<Output = Result<Vec<license::PolicyRule>>>,
    ) -> Result<()> {
        if let Some(s) = scope
            && (s.len() > 64
                || s.chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != ':' && c != '-'))
        {
            anyhow::bail!("Invalid policy scope");
        }

        let policies = policies.await?;

        if ctx.json {
            let filtered: Vec<&license::PolicyRule> = policies
                .iter()
                .filter(|p| scope.is_none_or(|s| p.scope == s))
                .collect();
            let body = serde_json::to_string_pretty(&filtered)?;
            println!("{body}");
            return Ok(());
        }

        if policies.is_empty() {
            execute_cmd(Cmd::batch([
                Cmd::header("Policy Configuration", "No active policies"),
                Cmd::spacer(),
                Cmd::info("Enterprise policies can be configured in the dashboard"),
            ]))?;
            return Ok(());
        }

        let policy_list = format_policy_rows(&policies, scope);
        let policy_count = policy_list.len();
        execute_cmd(Cmd::batch([
            Cmd::header(
                "Policy Configuration",
                format!("{policy_count} active policies"),
            ),
            Cmd::spacer(),
            Cmd::card("Active Policies", policy_list),
        ]))?;

        Ok(())
    }
}

// Helper types and functions

#[derive(Debug, Serialize, Deserialize)]
struct Report {
    generated_at: i64,
    #[serde(rename = "report_type")]
    kind: String,
    summary: ReportSummary,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReportSummary {
    total_machines: usize,
    validation_failures: u64,
    rate_limit_hits: u64,
    security_audit_requests: u64,
}

fn observed_report_summary(
    total_machines: usize,
    validation_failures: u64,
    rate_limit_hits: u64,
    security_audit_requests: u64,
) -> ReportSummary {
    ReportSummary {
        total_machines,
        validation_failures,
        rate_limit_hits,
        security_audit_requests,
    }
}

#[cfg(unix)]
async fn collect_report_metrics(
    socket_override: Option<std::path::PathBuf>,
) -> crate::core::metrics::MetricsSnapshot {
    match tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut client = match socket_override {
            Some(path) => crate::core::client::DaemonClient::probe_socket(path).await?,
            None => crate::core::client::DaemonClient::connect().await?,
        };
        client.metrics().await
    })
    .await
    {
        Ok(Ok(snapshot)) => snapshot,
        _ => crate::core::metrics::GLOBAL_METRICS.snapshot(),
    }
}

async fn generate_report_with(
    report_type: &str,
    members: impl std::future::Future<Output = Result<Vec<license::TeamMember>>>,
) -> Result<Report> {
    // A failed team lookup must not become a fabricated zero-machine report.
    let members = members
        .await
        .context("Failed to fetch team members for enterprise report")?;
    let machine_count = members.len();

    // Prefer live daemon metrics (which track requests across CLI invocations)
    // over process-local counters that start at zero in a fresh CLI process.
    #[cfg(unix)]
    let metrics = collect_report_metrics(None).await;
    #[cfg(not(unix))]
    let metrics = crate::core::metrics::GLOBAL_METRICS.snapshot();

    Ok(Report {
        generated_at: jiff::Timestamp::now().as_second(),
        kind: report_type.to_string(),
        summary: observed_report_summary(
            machine_count,
            metrics.validation_failures,
            metrics.rate_limit_hits,
            metrics.security_audit_requests,
        ),
    })
}

const CHANGE_LOG_LIMIT: usize = 100;

fn generate_audit_export_limitations(period_label: &str) -> Result<String> {
    serde_json::to_string_pretty(&serde_json::json!({
        "period_label": period_label,
        "period_filter_applied": false,
        "change_log_recent_entry_limit": CHANGE_LOG_LIMIT,
        "inventory_scope": "current snapshot",
        "unavailable_evidence": [{
            "artifact": "access-control-matrix",
            "reason": "No authoritative identity-provider role source is configured; OMG will not fabricate access-control evidence."
        }]
    }))
    .context("Failed to serialize audit export limitations")
}

fn generate_change_log_json() -> Result<String> {
    generate_change_log_json_with(|| {
        crate::core::security::audit::AuditLogger::open_existing()
            .context("Failed to open audit log for enterprise export")
    })
}

fn generate_change_log_json_with(
    open: impl FnOnce() -> Result<Option<crate::core::security::audit::AuditLogger>>,
) -> Result<String> {
    let entries = match open()? {
        Some(logger) => match logger.get_recent(CHANGE_LOG_LIMIT) {
            Ok(entries) => entries,
            Err(error) if error.is_not_found() => Vec::new(),
            Err(error) => {
                return Err(error)
                    .context("Failed to read audit log entries for enterprise export");
            }
        },
        None => Vec::new(),
    };
    serde_json::to_string(&entries).context("Failed to serialize audit log entries")
}

fn generate_policy_json() -> Result<String> {
    let policy = crate::core::security::SecurityPolicy::load_default()
        .context("Failed to load security policy for enterprise export")?;
    serde_json::to_string_pretty(&policy).context("Failed to serialize security policy")
}

#[cfg(any(feature = "arch", test))]
fn serialize_installed_packages_csv_rows(
    rows: impl IntoIterator<Item = (String, String, String)>,
) -> Result<String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(["package", "version", "description"])?;
    for (name, version, description) in rows {
        let name = spreadsheet_safe_cell(&name);
        let version = spreadsheet_safe_cell(&version);
        let description = spreadsheet_safe_cell(&description);
        writer.write_record([&*name, &*version, &*description])?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|error| anyhow::anyhow!("Failed to finish installed-package CSV: {error}"))?;
    String::from_utf8(bytes).context("Installed-package CSV was not UTF-8")
}

#[cfg(any(feature = "arch", test))]
fn serialize_sbom_json_components(
    packages: &[crate::package_managers::LocalPackage],
) -> Result<String> {
    let components: Vec<serde_json::Value> = packages
        .iter()
        .map(|pkg| {
            serde_json::json!({
                "type": "library",
                "name": pkg.name,
                "version": pkg.version.to_string(),
                "description": pkg.description,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }))
    .context("Failed to serialize SBOM inventory")
}

fn generate_installed_package_artifacts() -> Result<(String, String)> {
    #[cfg(feature = "arch")]
    {
        let packages = crate::package_managers::list_installed_fast()
            .context("Failed to list installed packages for enterprise export")?;
        let csv = serialize_installed_packages_csv_rows(packages.iter().map(|package| {
            (
                package.name.clone(),
                package.version.to_string(),
                package.description.clone(),
            )
        }))?;
        let sbom = serialize_sbom_json_components(&packages)?;
        Ok((csv, sbom))
    }

    #[cfg(not(feature = "arch"))]
    {
        anyhow::bail!("Installed-package export requires the Arch package backend");
    }
}

#[derive(Debug, Serialize)]
struct LicenseScan {
    total: usize,
    by_license: HashMap<String, usize>,
    violations: Vec<LicenseViolation>,
    unknown: Vec<String>,
    unresolved_review: Vec<LicenseReview>,
}

#[derive(Debug, Serialize)]
struct LicenseReview {
    package: String,
    license: String,
}

#[derive(Debug, Serialize)]
struct LicenseViolation {
    package: String,
    license: String,
    reason: String,
}

#[cfg(feature = "arch")]
fn enterprise_license_review_reason(category: LicenseCategory) -> Option<&'static str> {
    match category {
        LicenseCategory::StrongCopyleft => {
            Some("Strong copyleft license (AGPL) requires legal review")
        }
        LicenseCategory::Copyleft => Some("Copyleft license requires legal review"),
        _ => None,
    }
}

fn perform_license_scan() -> Result<LicenseScan> {
    #[cfg(not(feature = "arch"))]
    anyhow::bail!("Enterprise license scan requires the Arch package backend");

    #[cfg(feature = "arch")]
    {
        anyhow::ensure!(
            matches!(
                crate::package_managers::resolve_backend()?,
                crate::package_managers::Backend::Arch | crate::package_managers::Backend::Mock
            ),
            "Enterprise license scanning through ALPM requires an Arch host"
        );
        let packages = crate::package_managers::pacman_db::list_local_cached()
            .context("Failed to list installed packages for license scan")?;
        let mut by_license: HashMap<String, usize> = HashMap::new();
        let mut violations: Vec<LicenseViolation> = Vec::new();
        let mut unknown: Vec<String> = Vec::new();
        let mut unresolved_review = Vec::new();
        let total = packages.len();
        for pkg in packages {
            if pkg.licenses.is_empty() {
                unknown.push(pkg.name.clone());
            } else {
                for lic in &pkg.licenses {
                    *by_license.entry(lic.clone()).or_insert(0) += 1;
                    let assessment = assess_license_expression(lic);
                    if assessment.unresolved_review {
                        unresolved_review.push(LicenseReview {
                            package: pkg.name.clone(),
                            license: lic.clone(),
                        });
                    }
                    if let Some(reason) = enterprise_license_review_reason(assessment.category) {
                        violations.push(LicenseViolation {
                            package: pkg.name.clone(),
                            license: lic.clone(),
                            reason: reason.to_string(),
                        });
                    }
                }
            }
        }
        Ok(LicenseScan {
            total,
            by_license,
            violations,
            unknown,
            unresolved_review,
        })
    }
}

fn license_inventory_rows(scan: &LicenseScan) -> Vec<String> {
    let assignments = scan.by_license.values().copied().sum::<usize>();
    let mut rows = scan
        .by_license
        .iter()
        .map(|(license, count)| {
            let percentage = if assignments == 0 {
                0.0
            } else {
                (*count as f32 / assignments as f32) * 100.0
            };
            let review = if crate::core::security::policy::assess_license_expression(license)
                .unresolved_review
            {
                " [unresolved license review]"
            } else {
                ""
            };
            let safe_license = crate::cli::style::sanitize_terminal_text(license);
            format!("{safe_license}: {count} assignments ({percentage:.0}%){review}")
        })
        .collect::<Vec<_>>();
    rows.sort_unstable();
    rows
}

fn generate_license_csv(scan: &LicenseScan) -> Result<String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(["license", "count", "unresolved_review"])?;
    let mut licenses: Vec<_> = scan.by_license.iter().collect();
    licenses.sort_unstable_by_key(|(left, _)| *left);
    for (license, count) in licenses {
        let unresolved_review =
            crate::core::security::policy::assess_license_expression(license).unresolved_review;
        let license = spreadsheet_safe_cell(license);
        writer.write_record([
            &*license,
            count.to_string().as_str(),
            if unresolved_review { "true" } else { "false" },
        ])?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|error| anyhow::anyhow!("Failed to finish license CSV: {error}"))?;
    String::from_utf8(bytes).context("License CSV was not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executive_summary_uses_observed_counters_without_estimates() {
        let summary = observed_report_summary(3, 4, 5, 6);

        assert_eq!(summary.total_machines, 3);
        assert_eq!(summary.validation_failures, 4);
        assert_eq!(summary.rate_limit_hits, 5);
        assert_eq!(summary.security_audit_requests, 6);
    }

    #[test]
    fn audit_export_limitations_do_not_fabricate_access_control_evidence() {
        let limitations = generate_audit_export_limitations("2025-Q1").expect("limitations JSON");
        let metadata: serde_json::Value = serde_json::from_str(&limitations).expect("valid JSON");
        assert_eq!(metadata["period_label"], "2025-Q1");
        assert_eq!(metadata["period_filter_applied"], false);
        assert_eq!(metadata["change_log_recent_entry_limit"], 100);

        assert!(limitations.contains("access-control-matrix"));
        assert!(limitations.contains("authoritative"));
        assert!(!limitations.contains("owner,global,all"));
    }

    #[test]
    fn enterprise_csv_exports_quote_fields_and_neutralize_formulas() {
        let installed = serialize_installed_packages_csv_rows([(
            "=package".to_string(),
            "+1.0".to_string(),
            "description, with comma".to_string(),
        )])
        .expect("installed package CSV");
        assert!(installed.contains("'=package,'+1.0,\"description, with comma\""));

        let scan = LicenseScan {
            total: 1,
            by_license: HashMap::from([("=HYPERLINK(\"https://example.com\")".to_string(), 1)]),
            violations: Vec::new(),
            unknown: Vec::new(),
            unresolved_review: Vec::new(),
        };
        let licenses = generate_license_csv(&scan).expect("license CSV");
        assert!(licenses.contains("\"'=HYPERLINK(\"\"https://example.com\"\")\",1"));
    }

    #[test]
    #[cfg(feature = "arch")]
    fn enterprise_review_reason_classifies_the_copyleft_family() {
        // The three cases a "GPL" substring test got wrong.
        assert_eq!(
            enterprise_license_review_reason(assess_license_expression("MPL-2.0").category),
            Some("Copyleft license requires legal review"),
            "MPL-2.0 is copyleft but contains no GPL substring"
        );
        assert_eq!(
            enterprise_license_review_reason(assess_license_expression("AGPL-3.0").category),
            Some("Strong copyleft license (AGPL) requires legal review"),
            "AGPL must not be reported as plain copyleft"
        );
        assert_eq!(
            enterprise_license_review_reason(assess_license_expression("LGPL-2.1").category),
            Some("Copyleft license requires legal review"),
            "LGPL is copyleft and must not be named GPL"
        );
    }

    #[test]
    #[cfg(feature = "arch")]
    fn enterprise_review_reason_matches_the_audit_classifier() {
        for license in ["GPL-2.0", "GPL-3.0", "LGPL-2.1", "MPL-2.0", "AGPL-3.0"] {
            assert!(
                enterprise_license_review_reason(assess_license_expression(license).category)
                    .is_some(),
                "{license}"
            );
        }
        for license in [
            "MIT",
            "Apache-2.0",
            "BSD-3-Clause",
            "Unlicense",
            "SSPL-1.0",
            "BUSL-1.1",
            "LicenseRef-Proprietary",
            "LIMITED",
        ] {
            assert_eq!(
                enterprise_license_review_reason(assess_license_expression(license).category),
                None,
                "{license} should not require copyleft review"
            );
        }
    }

    #[test]
    fn unresolved_license_assignments_survive_enterprise_inventory_and_exports() {
        let expression = "MIT AND LicenseRef-private";
        let scan = LicenseScan {
            total: 1,
            by_license: HashMap::from([(expression.into(), 2)]),
            violations: Vec::new(),
            unknown: Vec::new(),
            unresolved_review: vec![
                LicenseReview {
                    package: "mixed".into(),
                    license: expression.into(),
                },
                LicenseReview {
                    package: "mixed".into(),
                    license: expression.into(),
                },
            ],
        };
        assert_eq!(scan.unresolved_review.len(), 2);
        assert_eq!(
            license_inventory_rows(&scan),
            ["MIT AND LicenseRef-private: 2 assignments (100%) [unresolved license review]"]
        );
        let json = serde_json::to_value(&scan).unwrap();
        assert_eq!(json["unresolved_review"][0]["package"], "mixed");
        assert_eq!(json["unresolved_review"][0]["license"], expression);
        assert_eq!(json["by_license"][expression], 2);
        let csv = generate_license_csv(&scan).unwrap();
        assert!(csv.contains("license,count,unresolved_review"));
        assert!(csv.contains("MIT AND LicenseRef-private,2,true"));
    }

    #[test]
    fn license_inventory_handles_empty_and_multi_license_scans() {
        let empty = LicenseScan {
            total: 0,
            by_license: HashMap::new(),
            violations: Vec::new(),
            unknown: Vec::new(),
            unresolved_review: Vec::new(),
        };
        assert!(license_inventory_rows(&empty).is_empty());

        let scan = LicenseScan {
            total: 2,
            by_license: HashMap::from([("MIT".to_string(), 2), ("Apache-2.0".to_string(), 1)]),
            violations: Vec::new(),
            unknown: Vec::new(),
            unresolved_review: Vec::new(),
        };
        let rows = license_inventory_rows(&scan);
        assert!(
            rows.iter()
                .any(|row| row.contains("MIT: 2 assignments (67%)"))
        );
        assert!(
            rows.iter()
                .any(|row| row.contains("Apache-2.0: 1 assignments (33%)"))
        );
        assert!(!rows.iter().any(|row| row.contains("NaN")));
    }

    #[tokio::test]
    async fn invalid_compliance_export_and_policy_scope_fail_directly() {
        let ctx = CliContext { json: false };
        let export_err = audit_export("invalid", None, ".", &ctx).unwrap_err();
        assert!(
            export_err
                .to_string()
                .contains("Invalid compliance export input")
        );
        let scope_err = policy::show(Some("bad scope!"), &ctx).await.unwrap_err();
        assert!(scope_err.to_string().contains("Invalid policy scope"));
    }

    #[tokio::test]
    async fn report_write_license_export_unknown_card_and_metrics_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let report_path = dir.path().join("report.json");
        let report = Report {
            generated_at: 1_700_000_000,
            kind: "executive".to_string(),
            summary: observed_report_summary(2, 1, 0, 3),
        };
        write_report_file(&report_path, &report).expect("write report");
        assert!(report_path.is_file());

        let scan = LicenseScan {
            total: 2,
            by_license: HashMap::from([("MIT".to_string(), 1)]),
            violations: Vec::new(),
            unknown: vec!["mystery-pkg".to_string()],
            unresolved_review: Vec::new(),
        };
        let csv = serialize_license_export(&scan, "csv").expect("csv export");
        assert!(csv.contains("MIT,1,false"));
        let json = serialize_license_export(&scan, "json").expect("json export");
        assert!(json.contains("mystery-pkg"));
        let cmd = render_license_scan_cmd(scan, Cmd::none());
        assert!(matches!(cmd, Cmd::Batch(_)));

        #[cfg(unix)]
        {
            use futures::{SinkExt as _, StreamExt as _};
            use std::os::unix::fs::PermissionsExt as _;
            use tokio::net::UnixListener;
            use tokio_util::codec::{Framed, LengthDelimitedCodec};

            // Fallback when default daemon is unavailable
            let _fallback = collect_report_metrics(None).await;

            // Live daemon metrics snapshot path
            let sock_dir = tempfile::tempdir().expect("sock dir");
            std::fs::set_permissions(sock_dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod sock dir");
            let sock_path = sock_dir.path().join("omg.sock");
            let listener = UnixListener::bind(&sock_path).expect("bind mock daemon");
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut framed = Framed::new(stream, LengthDelimitedCodec::new());
                let req_bytes = framed.next().await.expect("frame").expect("bytes");
                let (_, payload) = crate::daemon::protocol::split_frame(&req_bytes).expect("split");
                let req: crate::daemon::protocol::Request =
                    bitcode::deserialize(payload).expect("decode");
                let resp = crate::daemon::protocol::Response::Success {
                    id: req.id(),
                    result: crate::daemon::protocol::ResponseResult::Metrics(
                        crate::core::metrics::GLOBAL_METRICS.snapshot(),
                    ),
                };
                let wire = crate::daemon::protocol::encode_frame(&resp).expect("encode");
                framed.send(wire.into()).await.expect("send");
            });
            let _live = collect_report_metrics(Some(sock_path)).await;
            server.await.expect("mock daemon");
        }

        let dir = tempfile::tempdir().expect("report dir");
        reports_with("executive", dir.path(), async { Ok(Vec::new()) }, false)
            .await
            .expect("reports_with writes private report");
        reports_with("executive", dir.path(), async { Ok(Vec::new()) }, true)
            .await
            .expect("reports_with json mode writes private report");
        assert_eq!(
            license_export_filename("123", "JSON"),
            "license-scan-123.json"
        );
        assert_eq!(
            license_export_filename("123", "CSV"),
            "license-scan-123.csv"
        );
        let policy_rows = policy::format_policy_rows(
            &[license::PolicyRule {
                scope: "team\x1b[31m".to_string(),
                rule: "deny-agpl\u{202e}".to_string(),
                enforced: true,
            }],
            None,
        );
        assert_eq!(policy_rows.len(), 1);
        assert!(!policy_rows[0].contains('\x1b'));
        assert!(!policy_rows[0].contains('\u{202e}'));

        let hostile_scan = LicenseScan {
            total: 1,
            by_license: HashMap::from([("MIT\x1b[31m".to_string(), 1)]),
            violations: vec![LicenseViolation {
                package: "evil\x1b[31m".to_string(),
                license: "AGPL-3.0".to_string(),
                reason: "bad\u{202e}".to_string(),
            }],
            unknown: vec!["mystery\x07".to_string()],
            unresolved_review: Vec::new(),
        };
        let inv_rows = license_inventory_rows(&hostile_scan);
        assert!(!inv_rows[0].contains('\x1b'));
        let _ = render_license_scan_cmd(hostile_scan, Cmd::none());

        let sbom = serialize_sbom_json_components(&[crate::package_managers::LocalPackage {
            name: "zlib".to_string(),
            version: crate::package_managers::parse_version_or_zero("1.3.1"),
            description: "compression".to_string(),
            install_size: 0,
            reason: "explicit",
            licenses: Vec::new(),
        }])
        .expect("sbom json");
        assert!(sbom.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(sbom.contains("\"name\": \"zlib\""));
        let ctx = CliContext { json: false };
        let err = license_scan(Some("spdx"), &ctx)
            .expect_err("unsupported license export format must fail");
        assert!(
            err.to_string()
                .contains("Unsupported license export format")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let root = fs::canonicalize(dir.path()).expect("canonical dir");
            let target_dir = root.join("real-out");
            fs::create_dir(&target_dir).expect("mkdir real-out");
            let sym_out = root.join("sym-out");
            std::os::unix::fs::symlink(&target_dir, &sym_out).expect("symlink out");
            ensure_safe_audit_export_dir(&target_dir).expect("real directory must be accepted");
            let err = ensure_safe_audit_export_dir(&sym_out)
                .expect_err("symlinked audit export target must be rejected");
            assert!(err.to_string().contains("symlinked"));
            let nested_err = create_safe_audit_export_dir(&sym_out.join("nested"))
                .expect_err("symlinked ancestor must be rejected");
            assert!(nested_err.to_string().contains("symlinked"));

            let private_out = root.join("private-out");
            create_safe_audit_export_dir(&private_out).expect("private dir created");
            assert_eq!(
                fs::metadata(&private_out)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        let export_dir = dir.path().join("soc2-export");
        let export_str = export_dir.to_str().expect("utf8");
        let _ = audit_export(
            "soc2",
            Some("2025-Q1"),
            export_str,
            &CliContext { json: false },
        );
        let _ = audit_export(
            "soc2",
            Some("2025-Q1"),
            export_str,
            &CliContext { json: true },
        );
        render_audit_export_result(
            "soc2",
            "2025-Q1",
            export_str,
            &[format!("{export_str}/limitations.json")],
            vec![format!("{export_str}/limitations.json")],
            true,
        )
        .expect("audit export json render");
        render_audit_export_result(
            "soc2",
            "2025-Q1",
            export_str,
            &[format!("{export_str}/limitations.json")],
            vec![format!("{export_str}/limitations.json")],
            false,
        )
        .expect("audit export human render");

        let _ = license_scan(None, &CliContext { json: true });
        render_license_scan_output(
            LicenseScan {
                total: 1,
                by_license: HashMap::from([("MIT".to_string(), 1)]),
                violations: Vec::new(),
                unknown: Vec::new(),
                unresolved_review: Vec::new(),
            },
            Some("license-scan-1.json".to_string()),
            true,
        )
        .expect("license scan json output");
        render_license_scan_output(
            LicenseScan {
                total: 1,
                by_license: HashMap::from([("MIT".to_string(), 1)]),
                violations: Vec::new(),
                unknown: Vec::new(),
                unresolved_review: Vec::new(),
            },
            Some("license-scan-1.csv".to_string()),
            false,
        )
        .expect("license scan human output with file");
        render_license_scan_output(
            LicenseScan {
                total: 0,
                by_license: HashMap::new(),
                violations: Vec::new(),
                unknown: Vec::new(),
                unresolved_review: Vec::new(),
            },
            None,
            false,
        )
        .expect("license scan human output without file");

        let rules = vec![
            license::PolicyRule {
                scope: "team".to_string(),
                rule: "deny-agpl".to_string(),
                enforced: true,
            },
            license::PolicyRule {
                scope: "global".to_string(),
                rule: "audit-gpl".to_string(),
                enforced: false,
            },
        ];
        assert_eq!(policy::format_policy_rows(&rules, Some("team")).len(), 1);
        policy::show_with(Some("team"), &CliContext { json: true }, async {
            Ok(rules.clone())
        })
        .await
        .expect("policy show json");
        policy::show_with(None, &CliContext { json: false }, async { Ok(Vec::new()) })
            .await
            .expect("policy show empty");
        policy::show_with(Some("team"), &CliContext { json: false }, async {
            Ok(rules)
        })
        .await
        .expect("policy show filtered");
    }

    #[test]
    #[serial_test::serial]
    fn audit_export_relative_path_covers_json_and_human_modes() {
        struct CwdGuard(std::path::PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let original_cwd = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(dir.path()).expect("chdir tempdir");
        let _guard = CwdGuard(original_cwd);

        let _ = audit_export(
            "soc2",
            Some("2025-Q1"),
            "soc2-export-human",
            &CliContext { json: false },
        );
        let _ = audit_export(
            "soc2",
            Some("2025-Q1"),
            "soc2-export-json",
            &CliContext { json: true },
        );
    }

    #[test]
    #[serial_test::serial]
    fn generate_change_log_json_uses_open_existing_and_handles_all_logger_states() -> Result<()> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        }

        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().to_str().expect("utf8"))),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
            ],
            || -> Result<()> {
                let json = generate_change_log_json()?;
                assert!(json.starts_with('['));
                assert!(
                    !dir.path().join("audit").exists(),
                    "enterprise change-log read must not create audit directory"
                );
                Ok(())
            },
        )
        .expect("change log json without audit dir");

        assert_eq!(generate_change_log_json_with(|| Ok(None))?, "[]");

        let vanished_dir = dir.path().join("vanished");
        let vanished_logger =
            crate::core::security::audit::AuditLogger::new_in(vanished_dir.join("audit.jsonl"))?;
        fs::remove_dir_all(&vanished_dir)?;
        assert_eq!(
            generate_change_log_json_with(|| Ok(Some(vanished_logger)))?,
            "[]"
        );

        let log_path = dir.path().join("present/audit.jsonl");
        let mut logger = crate::core::security::audit::AuditLogger::new_in(&log_path)?;
        logger
            .log(
                crate::core::security::audit::AuditEventType::ConfigChanged,
                crate::core::security::AuditSeverity::Info,
                "policy",
                "updated",
            )
            .expect("log change");
        let populated = generate_change_log_json_with(|| Ok(Some(logger)))?;
        assert!(populated.contains("updated"));

        let dir_as_log = dir.path().join("broken/audit.jsonl");
        let broken_logger = crate::core::security::audit::AuditLogger::new_in(&dir_as_log)?;
        fs::create_dir(&dir_as_log)?;
        let err = generate_change_log_json_with(|| Ok(Some(broken_logger)))
            .expect_err("non-NotFound audit read error must propagate");
        assert!(err.to_string().contains("Failed to read audit log entries"));
        Ok(())
    }
}
