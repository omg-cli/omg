//! Security audit command implementations
//!
//! Provides CLI handlers for vulnerability scanning, SBOM generation, secret detection,
//! license compliance, artifact-signature verification, and audit log management.

use anyhow::{Context, Result};
use owo_colors::OwoColorize;

fn write_private_export(path: &std::path::Path, contents: &[u8]) -> Result<()> {
    // Security exports must never inherit a previously permissive mode from
    // the file they replace - force owner-only (0o600) through the replace.
    crate::core::safe_ops::atomic_write_file_sync_private(path, contents)
        .with_context(|| format!("Failed to write security export to {}", path.display()))
}

fn audit_severity_from_arg(severity: AuditLogSeverity) -> AuditSeverity {
    match severity {
        AuditLogSeverity::Debug => AuditSeverity::Debug,
        AuditLogSeverity::Info => AuditSeverity::Info,
        AuditLogSeverity::Warning => AuditSeverity::Warning,
        AuditLogSeverity::Error => AuditSeverity::Error,
        AuditLogSeverity::Critical => AuditSeverity::Critical,
    }
}

fn min_severity_from_arg(
    severity: VulnerabilitySeverity,
) -> crate::core::security::scan::MinimumSeverity {
    match severity {
        VulnerabilitySeverity::Low => crate::core::security::scan::MinimumSeverity::Low,
        VulnerabilitySeverity::Medium => crate::core::security::scan::MinimumSeverity::Medium,
        VulnerabilitySeverity::High => crate::core::security::scan::MinimumSeverity::High,
        VulnerabilitySeverity::Critical => crate::core::security::scan::MinimumSeverity::Critical,
    }
}

fn read_audit_entries(
    logger: &AuditLogger,
    limit: usize,
    severity_filter: Option<AuditSeverity>,
) -> Result<(Vec<crate::core::security::audit::AuditEntry>, usize)> {
    let result = if let Some(min_severity) = severity_filter {
        logger.filter_by_severity(min_severity).map(|mut entries| {
            entries.reverse();
            entries
        })
    } else {
        logger.get_recent(usize::MAX)
    };
    match result {
        Ok(mut entries) => {
            let total_matching = entries.len();
            entries.truncate(limit);
            Ok((entries, total_matching))
        }
        Err(error) if error.is_not_found() => Ok((Vec::new(), 0)),
        Err(error) => Err(error).context("Failed to read audit log entries"),
    }
}

use crate::cli::args::{
    AuditLogSeverity, ComplianceFramework, LicenseOutputFormat, VulnerabilitySeverity,
};
use crate::cli::{
    AuditCommands, CliContext, LocalCommandRunner, SlsaCertificateIdentity, style, ui,
};
#[cfg(unix)]
use crate::core::client::DaemonClient;
use crate::core::security::{AuditLogger, AuditSeverity, SbomGenerator, SecurityPolicy};
use crate::runtimes::eol::{EolStatus, evaluate_eol_runtimes};

impl LocalCommandRunner for AuditCommands {
    async fn execute(&self, ctx: &CliContext) -> Result<()> {
        let machine_stdout = ctx.json
            || matches!(
                self,
                AuditCommands::Licenses {
                    format,
                    export: None,
                    ..
                } if *format != LicenseOutputFormat::Table
            );
        if !machine_stdout {
            ui::print_spacer();
        }
        match self {
            AuditCommands::Check {
                ecosystem,
                name,
                version,
            } => check_package_version(ecosystem, name, version, ctx.json).await,
            AuditCommands::Scan { fail_on_findings } => {
                scan_with_options(ctx, *fail_on_findings).await
            }
            AuditCommands::Sbom {
                output,
                inventory_only,
            } => {
                // Advisory matching remains the fail-closed default. The explicit
                // inventory-only mode records that matching was skipped.
                generate_sbom(output.clone(), !inventory_only, ctx).await
            }
            AuditCommands::Secrets { path } => scan_secrets(path.clone(), ctx),
            AuditCommands::Log {
                limit,
                severity,
                export,
            } => view_audit_log_typed(
                *limit,
                severity.map(audit_severity_from_arg),
                export.clone(),
                ctx,
            ),
            AuditCommands::Verify => verify_audit_log(ctx),
            AuditCommands::Policy => show_policy(ctx),
            AuditCommands::Slsa {
                package,
                certificate_identity,
                bundle,
            } => check_slsa(package, certificate_identity, bundle.as_deref(), ctx).await,
            AuditCommands::Licenses {
                format,
                export,
                filter,
                check_policy,
            } => scan_licenses_typed(*format, export.clone(), filter.clone(), *check_policy, ctx),
            AuditCommands::Fix {
                dry_run,
                yes,
                min_severity,
            } => {
                fix_vulnerabilities_typed(*dry_run, *yes, min_severity_from_arg(*min_severity), ctx)
                    .await
            }
            AuditCommands::Export {
                framework,
                period,
                output,
            } => export_compliance_typed(*framework, period.clone(), output, ctx).await,
            AuditCommands::Eol => check_eol(ctx),
        }?;
        if !machine_stdout {
            ui::print_spacer();
        }
        Ok(())
    }
}

struct CoordinateDisplay<'a> {
    ecosystem: &'a str,
    name: &'a str,
    version: &'a str,
    allowed: bool,
    verdict: crate::core::security::vulnerability::LocalPolicyVerdict,
    findings: &'a [(&'a str, &'a str, &'a [String])],
    gaps: &'a [String],
}

fn verdict_label(
    verdict: crate::core::security::vulnerability::LocalPolicyVerdict,
) -> &'static str {
    use crate::core::security::vulnerability::LocalPolicyVerdict;
    match verdict {
        LocalPolicyVerdict::RejectMalware => "reject_malware",
        LocalPolicyVerdict::RejectExploited => "reject_exploited",
        LocalPolicyVerdict::WarnVulnerable => "warn_vulnerable",
        LocalPolicyVerdict::WarnPartial => "warn_partial",
        LocalPolicyVerdict::Allow => "allow",
    }
}

fn render_package_version_check(
    display: &CoordinateDisplay<'_>,
    assessment: &impl serde::Serialize,
    json: bool,
) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "package": {
                    "ecosystem": display.ecosystem,
                    "name": display.name,
                    "version": display.version,
                },
                "source": "OMG Security",
                "allowed": display.allowed,
                "assessment": assessment,
            })
        );
    } else {
        println!(
            "OMG Security  {}  {}",
            style::sanitize_terminal_text(&format!(
                "{} {} {}",
                display.ecosystem, display.name, display.version
            )),
            verdict_label(display.verdict)
        );
        for (id, summary, cves) in display.findings {
            println!(
                "  {}  {}",
                style::sanitize_terminal_text(id),
                style::sanitize_terminal_text(summary)
            );
            for cve in *cves {
                println!(
                    "    https://security.getomg.dev/cves/{}",
                    style::sanitize_terminal_text(cve)
                );
            }
        }
        for gap in display.gaps {
            println!("  Coverage gap  {}", style::sanitize_terminal_text(gap));
        }
    }
    anyhow::ensure!(
        display.allowed,
        "OMG Security did not clear this package version"
    );
    Ok(())
}

async fn check_package_version(
    ecosystem: &str,
    name: &str,
    version: &str,
    json: bool,
) -> Result<()> {
    use crate::core::security::vulnerability::VulnerabilityScanner;

    let scanner = VulnerabilityScanner::new();
    check_package_version_with(&scanner, ecosystem, name, version, json).await
}

async fn check_package_version_with(
    scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    ecosystem: &str,
    name: &str,
    version: &str,
    json: bool,
) -> Result<()> {
    let result = scanner
        .check_coordinate(ecosystem, name, version)
        .await
        .context("OMG Security could not assess this package")?;
    let findings: Vec<(&str, &str, &[String])> = result
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f.summary.as_str(), f.cves.as_slice()))
        .collect();
    render_package_version_check(
        &CoordinateDisplay {
            ecosystem,
            name,
            version,
            allowed: result.allowed(),
            verdict: result.verdict,
            findings: &findings,
            gaps: &result.gaps,
        },
        &result,
        json,
    )
}

/// Prefer the warm daemon, but keep scanning available without it.
pub(super) async fn security_audit_result()
-> Result<crate::core::security::scan::SecurityAuditResult> {
    #[cfg(unix)]
    if let Ok(mut client) = DaemonClient::connect().await {
        let result = client
            .security_audit()
            .await
            .context("Failed to run security audit")?;
        if !matches!(
            result.coverage,
            crate::core::security::scan::AuditCoverage::Unreported
        ) {
            return Ok(result);
        }
        tracing::warn!("Daemon audit omitted coverage; using the native audit instead");
    }
    let manager = crate::package_managers::get_package_manager()?;
    let scanner = crate::core::security::VulnerabilityScanner::new();
    crate::core::security::scan::scan_installed(manager.as_ref(), &scanner).await
}

pub(super) fn audit_coverage_warning(
    coverage: &crate::core::security::scan::AuditCoverage,
) -> Option<String> {
    use crate::core::security::scan::AuditCoverage;
    match coverage {
        AuditCoverage::Unreported => {
            Some("Advisory coverage was not reported; package safety is unknown.".into())
        }
        AuditCoverage::Reported {
            assessed,
            unassessed,
            ..
        } if !unassessed.is_empty() => Some(format!(
            "Advisory scope: {} assessed package(s), {} package(s) with unknown coverage; absence of findings does not establish safety.",
            assessed.len(),
            unassessed.len()
        )),
        AuditCoverage::Reported { .. } => None,
    }
}

/// Perform security audit (vulnerability scan)
pub async fn scan(ctx: &CliContext) -> Result<()> {
    scan_with_options(ctx, false).await
}

async fn scan_with_options(ctx: &CliContext, fail_on_findings: bool) -> Result<()> {
    use crate::core::security::{VulnerabilityScanner, project_lock::audit_project};

    let root = std::env::current_dir().context("Failed to locate the current project")?;
    let scanner = VulnerabilityScanner::new();
    let (system, project) = tokio::join!(security_audit_result(), audit_project(&root, &scanner));
    render_scan_results(ctx, fail_on_findings, system, project)
}

fn render_scan_results(
    ctx: &CliContext,
    fail_on_findings: bool,
    system: Result<crate::core::security::scan::SecurityAuditResult>,
    project: Result<Option<crate::core::security::project_lock::ProjectAudit>>,
) -> Result<()> {
    let total_findings = system.as_ref().map_or(0, |scan| scan.total_vulnerabilities)
        + project
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |scan| scan.result.total_vulnerabilities);

    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "system": system.as_ref().ok(),
                "project": project.as_ref().ok().and_then(Option::as_ref),
                "system_error": system.as_ref().err().map(ToString::to_string),
                "project_error": project.as_ref().err().map(ToString::to_string),
            })
        );
    } else {
        ui::print_header("Secure", "Vulnerability Scan");
        match &system {
            Ok(scan) => {
                println!("System packages");
                print_security_audit(scan);
                if scan.total_vulnerabilities > 0 {
                    ui::print_tip("Run 'omg audit sbom' for the system package report.");
                }
            }
            Err(error) => ui::print_warning(format!(
                "System advisory scan unavailable. {}",
                style::sanitize_terminal_text(&error.to_string())
            )),
        }
        match &project {
            Ok(Some(scan)) => {
                print_project_audit(scan.manager, &scan.result, scan.incomplete);
            }
            Ok(None) => {}
            Err(error) => ui::print_warning(format!(
                "Project advisory scan unavailable. {}",
                style::sanitize_terminal_text(&error.to_string())
            )),
        }
    }
    enforce_scan_findings(total_findings, fail_on_findings)?;
    enforce_fail_on_findings_coverage(
        system.as_ref().ok(),
        project
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|scan| (&scan.result, scan.incomplete)),
        fail_on_findings,
    )?;
    system.context("System advisory scan failed")?;
    project.context("Project advisory scan failed")?;
    Ok(())
}

#[cfg(all(test, unix))]
fn display_security_audit(
    res: &crate::core::security::scan::SecurityAuditResult,
    fail_on_findings: bool,
) -> Result<()> {
    print_security_audit(res);
    enforce_scan_findings(res.total_vulnerabilities, fail_on_findings)
}

pub(crate) fn print_project_audit(
    manager: &str,
    result: &crate::core::security::scan::SecurityAuditResult,
    incomplete: bool,
) {
    println!("Project dependencies ({manager})");
    if incomplete {
        ui::print_warning("Some project dependencies could not be verified.");
    }
    print_security_audit(result);
}

fn print_security_audit(res: &crate::core::security::scan::SecurityAuditResult) {
    let total_findings = res.total_vulnerabilities;
    let coverage_warning = audit_coverage_warning(&res.coverage);
    let incomplete_coverage = coverage_warning.is_some();
    if let Some(warning) = coverage_warning {
        ui::print_warning(warning);
    }
    if total_findings == 0 {
        if incomplete_coverage {
            ui::print_info("No findings were reported; advisory coverage is incomplete.");
        } else {
            ui::print_success("No vulnerabilities found in assessed packages.");
        }
    } else {
        print_vulnerability_summary(res.total_vulnerabilities, res.high_severity);
        println!();
        for (pkg, vulns) in &res.vulnerabilities {
            println!(
                "  {} ({} issues):",
                style::maybe_color(&style::sanitize_terminal_text(pkg), |t| t
                    .white()
                    .bold()
                    .to_string()),
                vulns.len()
            );
            for vuln in vulns {
                let score = vuln.score.as_deref().map_or_else(
                    || {
                        vuln.advisory_severity
                            .map(|severity| format!(" [Advisory severity: {severity:?}]"))
                            .unwrap_or_default()
                    },
                    |s| format!(" [Score: {}]", style::sanitize_terminal_text(s)),
                );
                println!(
                    "    {} {} - {}{}{}",
                    style::maybe_color("→", |t| t.red().to_string()),
                    style::maybe_color(&style::sanitize_terminal_text(&vuln.id), |t| t
                        .yellow()
                        .to_string()),
                    style::sanitize_terminal_text(&vuln.summary),
                    style::dim(&score),
                    if vuln.applicability
                        == crate::core::security::scan::FindingApplicability::Possible
                    {
                        " [possible match; applicability unverified]"
                    } else {
                        ""
                    }
                );
                let primary = crate::core::security::advisory_review::primary_advisory_link(vuln);
                if let Some(url) = &primary {
                    println!("      {url}");
                }
                if let Some(native) = &vuln.native_advisory {
                    for reference in &native.references {
                        if reference.kind == "OMG Security"
                            && let Some(url) =
                                crate::core::security::advisory_review::safe_reference(
                                    &reference.url,
                                )
                            && primary.as_ref() != Some(&url)
                        {
                            println!("      {url}");
                        }
                    }
                }
            }
            println!();
        }
    }
}

fn enforce_scan_findings(total_findings: usize, fail_on_findings: bool) -> Result<()> {
    anyhow::ensure!(
        !fail_on_findings || total_findings == 0,
        "Vulnerability scan found {total_findings} finding(s)"
    );
    Ok(())
}

fn enforce_fail_on_findings_coverage(
    system: Option<&crate::core::security::scan::SecurityAuditResult>,
    project: Option<(&crate::core::security::scan::SecurityAuditResult, bool)>,
    fail_on_findings: bool,
) -> Result<()> {
    if !fail_on_findings {
        return Ok(());
    }
    if let Some(sys) = system {
        anyhow::ensure!(
            audit_coverage_warning(&sys.coverage).is_none(),
            "Vulnerability scan failed: system advisory coverage is incomplete"
        );
    }
    if let Some((proj, incomplete)) = project {
        anyhow::ensure!(
            !incomplete && audit_coverage_warning(&proj.coverage).is_none(),
            "Vulnerability scan failed: project advisory coverage is incomplete"
        );
    }
    Ok(())
}

/// Generate SBOM (Software Bill of Materials)
pub async fn generate_sbom(
    output: Option<String>,
    include_vulns: bool,
    ctx: &CliContext,
) -> Result<()> {
    if !ctx.json {
        println!(
            "{} Generating Software Bill of Materials (CycloneDX 1.5)...\n",
            style::runtime("OMG")
        );
    }

    let generator = SbomGenerator::new().with_vulnerabilities(include_vulns);

    // The format string mirrors what `SbomGenerator` actually emits; keep the
    // two in sync when bumping spec versions.
    // Spec registry: https://cyclonedx.org/spec-version/
    let sbom = generator
        .generate_system_sbom()
        .await
        .context("Failed to generate system SBOM")?;
    export_sbom_report(&generator, sbom, output, include_vulns, ctx.json)
}

fn export_sbom_report(
    generator: &SbomGenerator,
    mut sbom: crate::core::security::Sbom,
    output: Option<String>,
    include_vulns: bool,
    json: bool,
) -> Result<()> {
    let coverage_warning = if include_vulns {
        let warning = sbom_coverage_warning(&sbom);
        if !json && let Some(ref warning) = warning {
            ui::print_warning(warning);
        }
        warning
    } else {
        mark_inventory_only(&mut sbom)?;
        if !json {
            println!(
                "{} Inventory only: advisory matching was skipped; an empty vulnerability list is not a clean scan.",
                style::warning("⚠")
            );
        }
        None
    };

    let path = if let Some(output_path) = output {
        let path = std::path::PathBuf::from(&output_path);
        generator.export_json(&sbom, &path)?;
        path
    } else {
        generator.export_default(&sbom)?
    };

    if json {
        println!(
            "{}",
            serde_json::json!({
                "output": path.display().to_string(),
                "format": "CycloneDX 1.5",
                "components": sbom.components.len(),
                "vulnerabilities": sbom.vulnerabilities.len(),
                "inventory_only": !include_vulns,
                "coverage_warning": coverage_warning,
            })
        );
        return Ok(());
    }

    println!(
        "{} SBOM generated with {} components",
        style::maybe_color("✓", |t| t.green().to_string()),
        style::runtime(&sbom.components.len().to_string())
    );

    if !sbom.vulnerabilities.is_empty() {
        println!(
            "{} {} vulnerabilities included",
            style::maybe_color("⚠", |t| t.yellow().to_string()),
            style::maybe_color(&sbom.vulnerabilities.len().to_string(), |t| {
                t.yellow().bold().to_string()
            })
        );
    }

    println!(
        "\n  {} {}",
        style::dim("Output:"),
        style::maybe_color(
            &style::sanitize_terminal_text(&path.display().to_string()),
            |t| t.white().to_string()
        )
    );
    println!("  {} CycloneDX 1.5 (JSON)", style::dim("Format:"));

    Ok(())
}

fn sbom_coverage_warning(sbom: &crate::core::security::Sbom) -> Option<String> {
    let properties = sbom
        .metadata
        .component
        .as_ref()
        .and_then(|component| component.properties.as_deref())
        .unwrap_or_default();
    let property = |name: &str| properties.iter().find(|property| property.name == name);
    match (
        property("omg:advisory-coverage").map(|property| property.value.as_str()),
        property("omg:advisory-unknown-count").and_then(|property| property.value.parse::<usize>().ok()),
    ) {
        (Some("reported"), Some(0)) => None,
        (Some("reported"), Some(unknown)) => Some(format!("SBOM advisory scope has {unknown} package(s) with unknown coverage; an empty findings list does not establish safety.")),
        _ => Some("SBOM advisory coverage was not reported; an empty findings list does not establish safety.".into()),
    }
}

fn mark_inventory_only(sbom: &mut crate::core::security::Sbom) -> Result<()> {
    let system = sbom
        .metadata
        .component
        .as_mut()
        .context("System SBOM is missing its operating-system component")?;
    system.properties.get_or_insert_with(Vec::new).push(
        crate::core::security::sbom::SbomProperty {
            name: "omg:advisory-scan".to_string(),
            value: "not-performed".to_string(),
        },
    );
    Ok(())
}

fn read_existing_audit_entries(
    limit: usize,
    severity_filter: Option<AuditSeverity>,
    open: impl FnOnce() -> Result<Option<AuditLogger>>,
) -> Result<(Vec<crate::core::security::audit::AuditEntry>, usize)> {
    let Some(logger) = open()? else {
        return Ok((Vec::new(), 0));
    };
    read_audit_entries(&logger, limit, severity_filter)
}

fn view_audit_log_typed(
    limit: Option<usize>,
    severity_filter: Option<AuditSeverity>,
    export: Option<String>,
    ctx: &CliContext,
) -> Result<()> {
    let effective_limit = limit.unwrap_or_else(|| if export.is_some() { usize::MAX } else { 20 });
    let (entries, total_matching) =
        read_existing_audit_entries(effective_limit, severity_filter, || {
            AuditLogger::open_existing().context("Failed to open audit log")
        })?;

    if let Some(export_path) = export {
        if !ctx.json {
            println!(
                "{} Exporting audit log to {}...",
                style::runtime("OMG"),
                style::maybe_color(&style::sanitize_terminal_text(&export_path), |t| t
                    .white()
                    .to_string())
            );
        }
        let path = std::path::PathBuf::from(&export_path);
        let format = if std::path::Path::new(&export_path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
        {
            "csv"
        } else {
            "json"
        };

        if format == "csv" {
            let mut csv = Vec::new();
            {
                let mut writer = csv::Writer::from_writer(&mut csv);
                writer.write_record([
                    "Timestamp",
                    "Severity",
                    "Event",
                    "Description",
                    "Resource",
                ])?;
                for entry in &entries {
                    let timestamp = spreadsheet_safe_cell(&entry.timestamp);
                    let severity = entry.severity.to_string();
                    let event = format!("{:?}", entry.event_type);
                    let description = spreadsheet_safe_cell(&entry.description);
                    let resource = spreadsheet_safe_cell(&entry.resource);
                    writer.write_record([
                        timestamp.as_ref(),
                        severity.as_str(),
                        event.as_str(),
                        description.as_ref(),
                        resource.as_ref(),
                    ])?;
                }
                writer.flush()?;
            }
            write_private_export(&path, &csv)?;
        } else {
            let json = serde_json::to_vec_pretty(&entries)?;
            write_private_export(&path, &json)?;
        }
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "exported": export_path,
                    "format": format,
                    "count": entries.len(),
                    "total": total_matching,
                })
            );
        } else {
            println!(
                "{} Export successful",
                style::maybe_color("✓", |t| t.green().to_string())
            );
        }
        return Ok(());
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "entries": entries,
                "showing": entries.len(),
                "total": total_matching,
            })
        );
        return Ok(());
    }

    println!("{} Security Audit Log\n", style::runtime("OMG"));

    if entries.is_empty() {
        println!(
            "  {} No audit entries found.",
            style::maybe_color("ℹ", |t| t.blue().to_string())
        );
        return Ok(());
    }

    for entry in &entries {
        let severity_badge = format_audit_severity_badge(entry.severity);

        println!(
            "  {} {} {} - {}",
            style::dim(&style::sanitize_terminal_text(&entry.timestamp)),
            severity_badge,
            style::maybe_color(&format!("{:?}", entry.event_type), |t| {
                t.cyan().to_string()
            }),
            style::sanitize_terminal_text(&entry.description)
        );
        if !entry.resource.is_empty() {
            println!(
                "      {} {}",
                style::dim("Resource:"),
                style::sanitize_terminal_text(&entry.resource)
            );
        }
    }

    println!(
        "{}",
        format_audit_log_summary(entries.len(), total_matching)
    );

    Ok(())
}

fn format_audit_log_summary(shown: usize, total: usize) -> String {
    format!(
        "\n  {} Showing {} of {} entries",
        style::maybe_color("ℹ", |t| t.blue().to_string()),
        shown,
        total
    )
}

/// Verify audit log integrity
pub fn verify_audit_log(ctx: &CliContext) -> Result<()> {
    let incomplete_marker = crate::core::paths::data_dir().join("audit/incomplete");
    verify_audit_log_with(&incomplete_marker, ctx, || {
        AuditLogger::open_existing().context("Failed to open audit log")
    })
}

fn verify_audit_log_with(
    incomplete_marker: &std::path::Path,
    ctx: &CliContext,
    open: impl FnOnce() -> Result<Option<AuditLogger>>,
) -> Result<()> {
    if !ctx.json {
        println!(
            "{} Verifying Audit Log Integrity...\n",
            style::runtime("OMG")
        );
    }

    let Some(logger) = open()? else {
        crate::core::security::audit::ensure_complete_collection(incomplete_marker)?;
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "exists": false,
                    "valid": true,
                    "total_entries": 0,
                    "valid_entries": 0,
                    "chain_valid": true,
                })
            );
        } else {
            println!(
                "  {} No audit log exists yet.",
                style::maybe_color("ℹ", |t| t.blue().to_string())
            );
        }
        return Ok(());
    };
    verify_audit_logger(&logger, ctx.json)
}

fn verify_audit_logger(logger: &AuditLogger, json: bool) -> Result<()> {
    logger.ensure_complete_collection()?;
    let report = match logger.verify_integrity() {
        Ok(report) => report,
        Err(error) if error.is_not_found() => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "exists": false,
                        "valid": true,
                        "total_entries": 0,
                        "valid_entries": 0,
                        "chain_valid": true,
                    })
                );
            } else {
                println!(
                    "  {} No audit log exists yet.",
                    style::maybe_color("ℹ", |t| t.blue().to_string())
                );
            }
            return Ok(());
        }
        Err(error) => {
            return Err(error).context("Failed to verify audit log integrity");
        }
    };

    if json {
        println!(
            "{}",
            serde_json::json!({
                "exists": true,
                "valid": report.is_valid(),
                "report": report,
            })
        );
        anyhow::ensure!(report.is_valid(), "Audit log integrity FAILED");
        return Ok(());
    }

    if report.is_valid() {
        println!(
            "{} Local audit chain consistency verified",
            style::maybe_color("✓", |t| t.green().to_string())
        );
        println!(
            "  {} {} entries",
            style::dim("Total:"),
            report.total_entries
        );
        println!(
            "  {} {} entries",
            style::dim("Valid:"),
            report.valid_entries
        );
        println!(
            "  {} Internally consistent; not authenticated",
            style::dim("Chain:")
        );
        println!(
            "  A log owner can rewrite and rehash history; this check does not prove authenticity or completeness."
        );
    } else {
        println!(
            "{} Audit log integrity FAILED",
            style::maybe_color("✗", |t| t.red().bold().to_string())
        );
        println!(
            "  {} {} entries",
            style::dim("Total:"),
            report.total_entries
        );
        println!(
            "  {} {} entries",
            style::dim("Valid:"),
            report.valid_entries
        );
        let chain_status = if report.chain_valid {
            "Intact".to_string()
        } else {
            style::maybe_color("BROKEN", |t| t.red().to_string())
        };
        println!("  {} {}", style::dim("Chain:"), chain_status);
        if let Some(first_invalid) = &report.first_invalid_entry {
            println!(
                "  {} {}",
                style::dim("First Invalid:"),
                style::maybe_color(&style::sanitize_terminal_text(first_invalid), |t| t
                    .red()
                    .to_string())
            );
        }
    }

    println!(
        "\n  {} {}",
        style::dim("Log Path:"),
        style::sanitize_terminal_text(&report.log_path.display().to_string())
    );

    anyhow::ensure!(report.is_valid(), "Audit log integrity FAILED");
    Ok(())
}

/// Show security policy status
pub fn show_policy(ctx: &CliContext) -> Result<()> {
    let policy = SecurityPolicy::load_default().context("Failed to load security policy")?;
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&policy)?);
        return Ok(());
    }
    println!("{} Security Policy Status\n", style::runtime("OMG"));
    render_policy(&policy);
    Ok(())
}

fn render_policy(policy: &SecurityPolicy) {
    println!(
        "  {} {}",
        style::dim("Minimum Grade:"),
        style::maybe_color(&policy.minimum_grade.to_string(), |t| {
            t.cyan().to_string()
        })
    );
    println!(
        "  {} {}",
        style::dim("AUR Allowed:"),
        if policy.allow_aur {
            style::version("Yes")
        } else {
            style::maybe_color("No", |t| t.red().to_string())
        }
    );
    println!(
        "  {} {}",
        style::dim("PGP Required:"),
        if policy.require_pgp {
            style::version("Yes")
        } else {
            style::maybe_color("No", |t| t.yellow().to_string())
        }
    );
    let advisory_req = match policy.advisory_requirement {
        crate::core::security::policy::AdvisoryRequirement::Optional => "optional",
        crate::core::security::policy::AdvisoryRequirement::Review => "review",
        crate::core::security::policy::AdvisoryRequirement::FreshSnapshot => "fresh_snapshot",
    };
    println!(
        "  {} {}",
        style::dim("Advisory Requirement:"),
        style::maybe_color(advisory_req, |t| t.cyan().to_string())
    );
    let arch_repos = if policy.arch_advisory_repositories.is_empty() {
        "(none)".to_string()
    } else {
        policy
            .arch_advisory_repositories
            .iter()
            .map(|repo| style::sanitize_terminal_text(repo))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "  {} {}",
        style::dim("Arch Advisory Repositories:"),
        style::maybe_color(&arch_repos, |t| t.cyan().to_string())
    );

    if !policy.banned_packages.is_empty() {
        println!(
            "\n  {} Banned Packages:",
            style::maybe_color("⚠", |t| t.yellow().to_string())
        );
        for pkg in &policy.banned_packages {
            println!(
                "    {} {}",
                style::maybe_color("•", |t| t.red().to_string()),
                style::sanitize_terminal_text(pkg)
            );
        }
    }

    if !policy.allowed_licenses.is_empty() {
        println!(
            "\n  {} Allowed Licenses:",
            style::maybe_color("ℹ", |t| t.blue().to_string())
        );
        for lic in &policy.allowed_licenses {
            println!(
                "    {} {}",
                style::maybe_color("•", |t| t.green().to_string()),
                style::sanitize_terminal_text(lic)
            );
        }
    }

    println!(
        "\n  {} Edit ~/.config/omg/policy.toml to customize",
        style::maybe_color("ℹ", |t| t.blue().to_string())
    );
}

fn enforce_secret_scan_result(result: &crate::core::security::SecretScanResult) -> Result<()> {
    match (result.critical_count, result.high_count) {
        (0, 0) => Ok(()),
        (critical, 0) => anyhow::bail!(
            "Secret scan failed: {critical} critical secret finding(s) require remediation"
        ),
        (0, high) => {
            anyhow::bail!("Secret scan failed: {high} high secret finding(s) require remediation")
        }
        (critical, high) => anyhow::bail!(
            "Secret scan failed: {critical} critical secret and {high} high secret finding(s) require remediation"
        ),
    }
}

/// Scan for leaked secrets
pub fn scan_secrets(path: Option<String>, ctx: &CliContext) -> Result<()> {
    use crate::core::security::SecretScanner;

    /// Number of findings printed before the "... and N more" summary.
    const DISPLAY_LIMIT: usize = 20;

    let scan_path = path.unwrap_or_else(|| ".".to_string());

    if !ctx.json {
        println!(
            "{} Scanning for secrets in {}...\n",
            style::runtime("OMG"),
            style::maybe_color(&style::sanitize_terminal_text(&scan_path), |t| t
                .white()
                .to_string())
        );
    }

    let scanner = SecretScanner::new();
    let findings = if std::path::Path::new(&scan_path).is_file() {
        scanner
            .scan_file(&scan_path)
            .with_context(|| format!("Failed to scan file {scan_path}"))?
    } else {
        scanner
            .scan_directory(&scan_path)
            .with_context(|| format!("Failed to scan directory {scan_path}"))?
    };

    let result = crate::core::security::SecretScanResult::from_findings(findings);
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "path": scan_path,
                "result": result,
            })
        );
        return enforce_secret_scan_result(&result);
    }

    if result.findings.is_empty() {
        println!(
            "{} No secrets detected.",
            style::maybe_color("✓", |t| t.green().to_string())
        );
        return Ok(());
    }

    println!(
        "{} Found {} potential secrets:\n",
        style::maybe_color("⚠", |t| t.yellow().bold().to_string()),
        style::maybe_color(&result.total_findings.to_string(), |t| {
            t.red().bold().to_string()
        })
    );

    for (tone, label, count) in [
        (ui::BadgeTone::Critical, "CRITICAL", result.critical_count),
        (ui::BadgeTone::Warning, "HIGH", result.high_count),
        (ui::BadgeTone::Info, "MEDIUM", result.medium_count),
        (ui::BadgeTone::Neutral, "LOW", result.low_count),
    ] {
        if count > 0 {
            println!("{}", format_finding_count_line(tone, label, count));
        }
    }

    println!();

    for finding in result.findings.iter().take(DISPLAY_LIMIT) {
        let severity_color = format_finding_severity(finding.severity);

        println!(
            "  [{}] {} in {}:{}",
            severity_color,
            style::maybe_color(&finding.secret_type.to_string(), |t| {
                t.cyan().to_string()
            }),
            style::dim(&style::sanitize_terminal_text(&finding.file_path)),
            finding.line_number
        );
        println!(
            "      {}",
            style::dim(&style::sanitize_terminal_text(&finding.redacted))
        );
    }

    if result.total_findings > DISPLAY_LIMIT {
        println!(
            "\n  {} ... and {} more",
            style::maybe_color("ℹ", |t| t.blue().to_string()),
            result.total_findings - DISPLAY_LIMIT
        );
    }

    if result.has_critical() {
        ui::print_critical_card(
            "Critical Secrets Detected",
            "Remove exposed secrets before committing or pushing.",
        );
    }

    enforce_secret_scan_result(&result)
}

/// Verify a Sigstore artifact signature against the required identity and issuer.
pub async fn check_slsa(
    package: &str,
    certificate_identity: &SlsaCertificateIdentity,
    bundle: Option<&str>,
    ctx: &CliContext,
) -> Result<()> {
    Box::pin(check_slsa_with(
        package,
        certificate_identity,
        bundle,
        ctx,
        verify_slsa_files,
    ))
    .await
}

async fn verify_slsa_files(
    path: std::path::PathBuf,
    bundle: Option<String>,
    certificate_identity: String,
    certificate_oidc_issuer: String,
) -> Result<crate::core::security::slsa::SlsaVerificationResult> {
    use crate::core::security::SlsaVerifier;

    let verifier = SlsaVerifier::new();
    if let Some(bundle_path) = bundle {
        let bundle_file = std::path::Path::new(&bundle_path);
        if !bundle_file.exists() {
            anyhow::bail!("Sigstore bundle not found: {bundle_path}");
        }
        verifier
            .verify_bundle(
                &path,
                bundle_file,
                &certificate_identity,
                &certificate_oidc_issuer,
            )
            .await
            .map_err(Into::into)
    } else {
        verifier
            .verify_provenance(
                &path,
                None::<&std::path::Path>,
                &certificate_identity,
                &certificate_oidc_issuer,
            )
            .await
            .map_err(Into::into)
    }
}

async fn check_slsa_with<F, Fut>(
    package: &str,
    certificate_identity: &SlsaCertificateIdentity,
    bundle: Option<&str>,
    ctx: &CliContext,
    verify: F,
) -> Result<()>
where
    F: FnOnce(std::path::PathBuf, Option<String>, String, String) -> Fut,
    Fut: std::future::Future<Output = Result<crate::core::security::slsa::SlsaVerificationResult>>,
{
    let certificate_oidc_issuer = certificate_identity.oidc_issuer.as_str();
    let certificate_identity = certificate_identity.identity.as_str();

    // SECURITY: Validate path
    crate::core::security::validate_relative_path(package)?;
    if let Some(bundle_path) = bundle {
        crate::core::security::validate_relative_path(bundle_path)?;
    }

    if !ctx.json {
        println!(
            "{} Verifying artifact signature for {}...\n",
            style::runtime("OMG"),
            style::maybe_color(&style::sanitize_terminal_text(package), |t| t
                .white()
                .to_string())
        );
    }

    let path = std::path::Path::new(package);
    if !path.exists() {
        anyhow::bail!("File not found: {package}");
    }

    let result = verify(
        path.to_path_buf(),
        bundle.map(ToOwned::to_owned),
        certificate_identity.to_owned(),
        certificate_oidc_issuer.to_owned(),
    )
    .await?;

    finish_slsa_verification(&result, ctx.json)
}

fn finish_slsa_verification(
    result: &crate::core::security::slsa::SlsaVerificationResult,
    json: bool,
) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "verified": result.verified,
                "slsa_level": result.slsa_level.to_string(),
                "transparency_log_entry": result.transparency_log_entry,
                "builder_id": result.builder_id,
                "build_timestamp": result.build_timestamp,
                "error": result.error,
            })
        );
    }
    if !result.verified {
        match result.error.as_deref() {
            Some(reason) => anyhow::bail!("Artifact signature verification failed: {reason}"),
            None => anyhow::bail!("Artifact signature verification failed"),
        }
    }
    if json {
        return Ok(());
    }
    println!(
        "{} Artifact signature verified against the required signer identity and OIDC issuer",
        style::maybe_color("✓", |t| t.green().to_string())
    );
    println!(
        "  {} {} (build provenance not verified)",
        style::dim("SLSA level:"),
        style::maybe_color(&result.slsa_level.to_string(), |t| t.cyan().to_string())
    );

    if let Some(entry) = &result.transparency_log_entry {
        println!(
            "  {} {}",
            style::dim("Rekor Entry:"),
            style::sanitize_terminal_text(entry)
        );
    }
    if let Some(builder) = &result.builder_id {
        println!(
            "  {} {}",
            style::dim("Signer:"),
            style::sanitize_terminal_text(builder)
        );
    }
    if let Some(timestamp) = &result.build_timestamp {
        println!(
            "  {} {}",
            style::dim("Build Time:"),
            style::sanitize_terminal_text(timestamp)
        );
    }
    Ok(())
}

#[cfg(test)]
use crate::core::security::policy::classify_license_expression;
use crate::core::security::policy::{
    LicenseClassification as LicenseCategory, assess_license_expression,
    combined_license_expression,
};

fn license_color(category: LicenseCategory) -> String {
    match category {
        LicenseCategory::Permissive => style::success("Permissive"),
        LicenseCategory::Copyleft => style::warning("Copyleft"),
        LicenseCategory::StrongCopyleft => style::error("Strong Copyleft"),
        LicenseCategory::Proprietary => style::error("Proprietary"),
        LicenseCategory::Unknown => style::dim("Unknown"),
    }
}

fn assess_combined_license(expression: Option<&str>) -> (LicenseCategory, bool) {
    let Some(expression) = expression else {
        return (LicenseCategory::Unknown, true);
    };
    let assessment = assess_license_expression(expression);
    (assessment.category, assessment.unresolved_review)
}

/// ALPM's display join is not expression syntax. Normalize only at this
/// installed-inventory caller, keeping the original metadata for serialization.
#[cfg(test)]
fn installed_license_assessment(license: &str) -> (LicenseCategory, bool) {
    let expression = combined_license_expression(license.split(',').map(str::trim));
    assess_combined_license(expression.as_deref())
}

type LicenseRow = (String, String, String, LicenseCategory, bool);

pub(crate) fn spreadsheet_safe_cell(value: &str) -> std::borrow::Cow<'_, str> {
    if value.starts_with(['\t', '\r']) || value.trim_start().starts_with(['=', '+', '-', '@']) {
        std::borrow::Cow::Owned(format!("'{value}"))
    } else {
        std::borrow::Cow::Borrowed(value)
    }
}

fn serialize_license_rows(format: LicenseOutputFormat, rows: &[LicenseRow]) -> Result<Vec<u8>> {
    match format {
        LicenseOutputFormat::Json => {
            let data: Vec<_> = rows
                .iter()
                .map(|(name, license, version, category, unresolved_review)| {
                    serde_json::json!({
                        "name": name,
                        "version": version,
                        "license": license,
                        "category": format!("{category:?}"),
                        "unresolved_review": unresolved_review
                    })
                })
                .collect();
            serde_json::to_vec_pretty(&data).map_err(Into::into)
        }
        LicenseOutputFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            writer.write_record([
                "Package",
                "Version",
                "License",
                "Category",
                "UnresolvedReview",
            ])?;
            for (name, license, version, category, unresolved_review) in rows {
                let name = spreadsheet_safe_cell(name);
                let version = spreadsheet_safe_cell(version);
                let license = spreadsheet_safe_cell(license);
                let category = format!("{category:?}");
                writer.write_record([
                    name.as_ref(),
                    version.as_ref(),
                    license.as_ref(),
                    category.as_str(),
                    if *unresolved_review { "true" } else { "false" },
                ])?;
            }
            writer
                .into_inner()
                .map_err(|error| anyhow::anyhow!("Failed to finish license CSV: {error}"))
        }
        LicenseOutputFormat::Table => {
            use std::fmt::Write as _;
            let mut content =
                String::from("Package\tVersion\tLicense\tCategory\tUnresolvedReview\n");
            for (name, license, version, category, unresolved_review) in rows {
                let _ = writeln!(
                    content,
                    "{}\t{}\t{}\t{category:?}\t{unresolved_review}",
                    style::sanitize_terminal_text(name),
                    style::sanitize_terminal_text(version),
                    style::sanitize_terminal_text(license)
                );
            }
            Ok(content.into_bytes())
        }
    }
}

fn license_token_matches_filter(license: &str, filter_terms: &[String]) -> bool {
    if filter_terms.is_empty() {
        return true;
    }
    let tokens = crate::core::security::policy::spdx_license_tokens(license);
    filter_terms.iter().any(|term| {
        tokens.iter().any(|token| {
            token == term
                || token.strip_suffix('+') == Some(term.as_str())
                || token
                    .strip_prefix(term.as_str())
                    .is_some_and(|rest| rest.starts_with('-'))
        })
    })
}

#[derive(Default)]
struct LicenseSummaryCounts {
    permissive: usize,
    copyleft: usize,
    strong_copyleft: usize,
    proprietary: usize,
    unknown: usize,
    unresolved_review: usize,
}

fn summarize_license_rows(rows: &[LicenseRow]) -> LicenseSummaryCounts {
    let mut counts = LicenseSummaryCounts::default();
    for (_, _, _, category, unresolved_review) in rows {
        match category {
            LicenseCategory::Permissive => counts.permissive += 1,
            LicenseCategory::Copyleft => counts.copyleft += 1,
            LicenseCategory::StrongCopyleft => counts.strong_copyleft += 1,
            LicenseCategory::Proprietary => counts.proprietary += 1,
            LicenseCategory::Unknown => counts.unknown += 1,
        }
        if *unresolved_review {
            counts.unresolved_review += 1;
        }
    }
    counts
}

fn scan_licenses_typed(
    format: LicenseOutputFormat,
    export: Option<String>,
    filter: Option<String>,
    check_policy: bool,
    ctx: &CliContext,
) -> Result<()> {
    let effective_format = if ctx.json && export.is_none() {
        LicenseOutputFormat::Json
    } else {
        format
    };

    if !ctx.json && (export.is_some() || effective_format == LicenseOutputFormat::Table) {
        println!(
            "{} Scanning installed packages for license information...\n",
            style::runtime("OMG")
        );
    }

    // Policy evaluation must cover every installed package. A display filter
    // cannot turn an omitted violation into a successful compliance check.
    let packages = installed_packages_with_licenses()?;
    let policy = if check_policy {
        Some(SecurityPolicy::load_default().context("Failed to load security policy")?)
    } else {
        None
    };

    scan_licenses_with(
        effective_format,
        export,
        filter,
        check_policy,
        ctx,
        packages,
        policy.as_ref(),
    )
}

fn scan_licenses_with(
    effective_format: LicenseOutputFormat,
    export: Option<String>,
    filter: Option<String>,
    check_policy: bool,
    ctx: &CliContext,
    packages: Vec<(String, String, String)>,
    policy: Option<&SecurityPolicy>,
) -> Result<()> {
    let installed_count = packages.len();

    let filter_terms: Vec<String> = filter
        .map(|f| f.split(',').map(|s| s.trim().to_lowercase()).collect())
        .unwrap_or_default();

    // Parse each package's ALPM license expression once, reusing it for both
    // full-inventory policy evaluation and filtered display/export assessment.
    let mut policy_violations = Vec::new();
    let mut filtered_packages: Vec<LicenseRow> = Vec::new();
    for (name, license, version) in packages {
        let expression = combined_license_expression(license.split(',').map(str::trim));
        if let Some(policy) = policy
            && !policy.allowed_licenses.is_empty()
            && !expression.as_deref().is_some_and(|expr| {
                crate::core::security::policy::license_matches_allowlist(
                    expr,
                    &policy.allowed_licenses,
                )
            })
        {
            policy_violations.push((name.clone(), license.clone(), "Not in allowed list"));
        }
        if license_token_matches_filter(&license, &filter_terms) {
            let (category, unresolved_review) = assess_combined_license(expression.as_deref());
            filtered_packages.push((name, license, version, category, unresolved_review));
        }
    }

    if export.is_none() && effective_format != LicenseOutputFormat::Table {
        use std::io::Write as _;
        let report = serialize_license_rows(effective_format, &filtered_packages)?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&report)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        return enforce_license_policy(&policy_violations);
    }

    if let Some(export_path) = export {
        let path = std::path::PathBuf::from(&export_path);
        let report = serialize_license_rows(effective_format, &filtered_packages)?;
        write_private_export(&path, &report)?;

        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "exported": export_path,
                    "format": effective_format.as_str(),
                    "count": filtered_packages.len(),
                    "installed_count": installed_count,
                    "policy_checked": check_policy,
                    "policy_violations": policy_violations
                        .iter()
                        .map(|(name, license, reason)| serde_json::json!({
                            "package": name,
                            "license": license,
                            "reason": reason,
                        }))
                        .collect::<Vec<_>>(),
                })
            );
            return enforce_license_policy(&policy_violations);
        }

        let counts = summarize_license_rows(&filtered_packages);
        print_license_summary(&counts);
        if check_policy {
            render_license_policy_violations(installed_count, &policy_violations);
        }
        println!(
            "{} Exported {} packages to {}",
            style::success("✓"),
            filtered_packages.len(),
            style::sanitize_terminal_text(&export_path)
        );
        return enforce_license_policy(&policy_violations);
    }

    let counts = summarize_license_rows(&filtered_packages);
    print_license_summary(&counts);

    if check_policy {
        render_license_policy_violations(installed_count, &policy_violations);
    }

    // Show first 20 packages in table format
    println!("  {}", style::header("Packages"));
    for (name, license, _, category, unresolved_review) in filtered_packages.iter().take(20) {
        println!(
            "    {} {} ({}){}",
            style::package(&style::sanitize_terminal_text(name)),
            style::dim(&style::sanitize_terminal_text(license)),
            license_color(*category),
            if *unresolved_review {
                " [unresolved license review]"
            } else {
                ""
            }
        );
    }
    if filtered_packages.len() > 20 {
        println!(
            "\n  {} Showing 20 of {} packages. Use --export to see all.",
            style::dim("..."),
            filtered_packages.len()
        );
    }

    enforce_license_policy(&policy_violations)
}

fn print_license_summary(counts: &LicenseSummaryCounts) {
    println!("  {}", style::header("License Summary"));
    println!(
        "    {} {}",
        style::success("Permissive:"),
        counts.permissive
    );
    println!("    {} {}", style::warning("Copyleft:"), counts.copyleft);
    if counts.strong_copyleft > 0 {
        println!(
            "    {} {}",
            style::error("Strong Copyleft (AGPL):"),
            counts.strong_copyleft
        );
    }
    if counts.proprietary > 0 {
        println!(
            "    {} {}",
            style::error("Proprietary:"),
            counts.proprietary
        );
    }
    if counts.unknown > 0 {
        println!("    {} {}", style::dim("Unknown:"), counts.unknown);
    }
    println!(
        "    {} {}",
        style::warning("Unresolved license review:"),
        counts.unresolved_review
    );
    println!();
}

type LicenseViolation = (String, String, &'static str);

fn render_license_policy_violations(
    installed_count: usize,
    policy_violations: &[LicenseViolation],
) {
    println!("  Policy checked all {installed_count} installed packages.");
    if policy_violations.is_empty() {
        println!(
            "  {} No configured license restrictions were violated\n",
            style::success("✓")
        );
    } else {
        println!("  {} License Policy Violations:\n", style::warning("⚠"));
        for (name, license, reason) in policy_violations {
            println!(
                "    {} {} ({}) - {}",
                style::error("✗"),
                style::sanitize_terminal_text(name),
                style::sanitize_terminal_text(license),
                reason
            );
        }
        println!();
    }
}

#[cfg(test)]
fn license_policy_violations(
    packages: &[(String, String, String)],
    policy: &SecurityPolicy,
) -> Vec<LicenseViolation> {
    let mut violations = Vec::new();
    for (name, license, _) in packages {
        // ALPM stores separate license entries; the display string joins them
        // with commas, but every entry represents a cumulative obligation.
        let expression = crate::core::security::policy::combined_license_expression(
            license.split(',').map(str::trim),
        );
        if !policy.allowed_licenses.is_empty()
            && !expression.as_deref().is_some_and(|expression| {
                crate::core::security::policy::license_matches_allowlist(
                    expression,
                    &policy.allowed_licenses,
                )
            })
        {
            violations.push((name.clone(), license.clone(), "Not in allowed list"));
        }
    }
    violations
}

fn enforce_license_policy(violations: &[LicenseViolation]) -> Result<()> {
    anyhow::ensure!(
        violations.is_empty(),
        "License policy check found {} violation(s)",
        violations.len()
    );
    Ok(())
}

fn installed_packages_with_licenses() -> Result<Vec<(String, String, String)>> {
    #[cfg(feature = "arch")]
    {
        anyhow::ensure!(
            matches!(
                crate::package_managers::resolve_backend()?,
                crate::package_managers::Backend::Arch | crate::package_managers::Backend::Mock
            ),
            "Native license scanning through ALPM requires an Arch host"
        );
        crate::package_managers::alpm_direct::list_installed_with_licenses()
    }
    #[cfg(not(feature = "arch"))]
    license_scan_requires_arch()
}

#[cfg(any(not(feature = "arch"), test))]
fn license_scan_requires_arch() -> Result<Vec<(String, String, String)>> {
    anyhow::bail!(
        "License scanning of installed packages is not available without the Arch backend"
    )
}

#[cfg(any(not(feature = "arch"), test))]
fn fix_requires_arch() -> Result<()> {
    anyhow::bail!(
        "Vulnerability auto-fix is not available without the Arch backend; upgrade the affected packages manually"
    )
}

#[cfg(any(feature = "arch", test))]
fn require_native_remediation(backend: crate::package_managers::Backend) -> Result<()> {
    anyhow::ensure!(
        backend == crate::package_managers::Backend::Arch,
        "Native update checks through ALPM require an Arch host"
    );
    Ok(())
}

#[cfg(any(feature = "arch", test))]
fn package_has_available_update(package: &str) -> Result<bool> {
    #[cfg(feature = "arch")]
    {
        require_native_remediation(crate::package_managers::resolve_backend()?)?;
        crate::package_managers::alpm_direct::has_update(package)
            .with_context(|| format!("Failed to check whether {package} has an available update"))
    }
    #[cfg(not(feature = "arch"))]
    {
        anyhow::bail!(
            "Cannot determine whether {package} has an available update without the Arch backend"
        )
    }
}

/// Separate applicable remediation candidates from source-review matches.
#[cfg(any(feature = "arch", test))]
fn remediation_findings(
    findings: &[crate::core::security::scan::Vulnerability],
    minimum: crate::core::security::scan::MinimumSeverity,
) -> (Vec<&str>, Vec<&str>) {
    let mut applicable = Vec::new();
    let mut possible = Vec::new();
    for finding in findings
        .iter()
        .filter(|finding| finding.meets_minimum(minimum))
    {
        if finding.applicability == crate::core::security::scan::FindingApplicability::Applicable {
            applicable.push(finding.id.as_str());
        } else {
            possible.push(finding.id.as_str());
        }
    }
    (applicable, possible)
}

#[cfg_attr(
    not(feature = "arch"),
    expect(
        clippy::unused_async,
        reason = "Async entry point used when Arch backend is enabled"
    )
)]
async fn fix_vulnerabilities_typed(
    dry_run: bool,
    yes: bool,
    min_severity: crate::core::security::scan::MinimumSeverity,
    ctx: &CliContext,
) -> Result<()> {
    #[cfg(not(feature = "arch"))]
    {
        let _ = (dry_run, yes, min_severity, ctx);
        fix_requires_arch()
    }
    #[cfg(feature = "arch")]
    {
        Box::pin(fix_vulnerabilities_with(
            FixVulnerabilityOptions {
                dry_run,
                yes,
                min_severity,
            },
            ctx,
            security_audit_result,
            package_has_available_update,
            confirm_security_upgrades,
            apply_native_security_updates,
        ))
        .await
    }
}

#[cfg(any(feature = "arch", test))]
struct FixVulnerabilityOptions {
    dry_run: bool,
    yes: bool,
    min_severity: crate::core::security::scan::MinimumSeverity,
}

#[cfg(feature = "arch")]
async fn apply_native_security_updates(packages: Vec<String>) -> Result<()> {
    require_native_remediation(crate::package_managers::resolve_backend()?)?;
    let pacman = crate::package_managers::ArchPackageManager::new();
    let history = crate::core::history::HistoryManager::new()?;
    apply_security_updates(&pacman, &history, &packages).await
}

#[cfg(any(feature = "arch", test))]
fn confirm_security_upgrades() -> Result<bool> {
    dialoguer::Confirm::new()
        .with_prompt("Proceed with upgrades?")
        .default(true)
        .interact()
        .map_err(anyhow::Error::from)
}

#[cfg(any(feature = "arch", test))]
async fn fix_vulnerabilities_with<FScan, FutScan, FUpd, FConfirm, FApply, FutApply>(
    options: FixVulnerabilityOptions,
    ctx: &CliContext,
    scan_fn: FScan,
    has_update: FUpd,
    confirm_fn: FConfirm,
    apply_fn: FApply,
) -> Result<()>
where
    FScan: FnOnce() -> FutScan,
    FutScan: std::future::Future<Output = Result<crate::core::security::scan::SecurityAuditResult>>,
    FUpd: Fn(&str) -> Result<bool>,
    FConfirm: FnOnce() -> Result<bool>,
    FApply: FnOnce(Vec<String>) -> FutApply,
    FutApply: std::future::Future<Output = Result<()>>,
{
    let FixVulnerabilityOptions {
        dry_run,
        yes,
        min_severity,
    } = options;
    if ctx.json && !dry_run && !yes {
        anyhow::bail!("--json with `audit fix` requires --dry-run or --yes");
    }

    if !ctx.json {
        println!(
            "{} Scanning for fixable vulnerabilities...\n",
            style::runtime("OMG")
        );
    }

    let scan_result = scan_fn().await?;

    let coverage_warning = audit_coverage_warning(&scan_result.coverage);
    let incomplete_coverage = coverage_warning.is_some();
    if !ctx.json
        && let Some(ref warning) = coverage_warning
    {
        ui::print_warning(warning);
    }
    if scan_result.total_vulnerabilities == 0 {
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": dry_run,
                    "upgraded": [],
                    "candidates": [],
                    "unfixable": [],
                    "manual_review": [],
                    "coverage_warning": coverage_warning,
                })
            );
        } else if incomplete_coverage {
            println!(
                "{} No findings were reported; advisory coverage is incomplete.",
                style::warning("⚠")
            );
        } else {
            println!(
                "{} No vulnerabilities found in assessed packages!",
                style::success("✓")
            );
        }
        return Ok(());
    }

    // Find packages with fixable vulnerabilities (single pass; each
    // vulnerability's CVSS string is parsed exactly once).
    let mut to_upgrade: Vec<String> = Vec::new();
    let mut unfixable: Vec<(String, String)> = Vec::new();
    let mut manual_review: Vec<(String, String)> = Vec::new();

    for (pkg, vulns) in &scan_result.vulnerabilities {
        let (severe_vulns, possible) = remediation_findings(vulns, min_severity);
        manual_review.extend(possible.into_iter().map(|id| (pkg.clone(), id.to_owned())));
        if severe_vulns.is_empty() {
            continue;
        }
        if has_update(pkg)? {
            to_upgrade.push(pkg.clone());
        } else {
            unfixable.extend(
                severe_vulns
                    .into_iter()
                    .map(|id| (pkg.clone(), id.to_string())),
            );
        }
    }

    if !ctx.json && !manual_review.is_empty() {
        println!(
            "\n{} Possible matches require manual package-source review; automatic remediation is unavailable:",
            style::warning("⚠")
        );
        for (package, id) in &manual_review {
            println!(
                "    {} - {}",
                style::sanitize_terminal_text(package),
                style::sanitize_terminal_text(id)
            );
        }
    }

    if to_upgrade.is_empty() {
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": dry_run,
                    "upgraded": [],
                    "candidates": [],
                    "unfixable": unfixable,
                    "manual_review": manual_review,
                    "coverage_warning": coverage_warning,
                })
            );
            return Ok(());
        }
        println!("{} No packages can be auto-fixed.", style::dim("•"));
        if !unfixable.is_empty() {
            println!(
                "\n  {} Unfixable vulnerabilities (no update available):\n",
                style::warning("⚠")
            );
            for (pkg, vuln) in &unfixable {
                println!(
                    "    {} {} - {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(pkg),
                    style::sanitize_terminal_text(vuln)
                );
            }
            println!(
                "\n  {} These may require manual intervention or upstream patches.",
                style::dim("ℹ")
            );
        }
        return Ok(());
    }

    if !ctx.json {
        print_upgrade_candidates(&to_upgrade);
    }

    if dry_run {
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "upgraded": [],
                    "candidates": to_upgrade,
                    "unfixable": unfixable,
                    "manual_review": manual_review,
                    "coverage_warning": coverage_warning,
                })
            );
        } else {
            println!("\n{} Dry run - no changes made.", style::dim("•"));
        }
        return Ok(());
    }

    if !yes {
        println!();
        if !confirm_fn()? {
            println!("{} Cancelled.", style::dim("•"));
            return Ok(());
        }
    }

    let upgraded = to_upgrade.clone();
    apply_fn(to_upgrade).await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "dry_run": false,
                "upgraded": upgraded,
                "candidates": upgraded,
                "unfixable": unfixable,
                "manual_review": manual_review,
                "coverage_warning": coverage_warning,
            })
        );
        return Ok(());
    }

    println!(
        "\n{} Upgraded {} package(s). Run `omg audit` to verify findings are resolved.",
        style::success("✓"),
        upgraded.len()
    );

    if !unfixable.is_empty() {
        println!(
            "\n{} {} vulnerabilities remain unfixable.",
            style::warning("⚠"),
            unfixable.len()
        );
    }

    Ok(())
}

#[cfg(any(feature = "arch", test))]
async fn apply_security_updates(
    backend: &dyn crate::package_managers::PackageManager,
    history: &crate::core::history::HistoryManager,
    packages: &[String],
) -> Result<()> {
    use crate::core::history::{PackageChange, TransactionType};

    if packages.is_empty() {
        return Ok(());
    }
    let updates = backend.list_updates().await?;
    let changes = packages
        .iter()
        .map(|package| {
            let update = updates
                .iter()
                .find(|update| update.name == *package)
                .with_context(|| {
                    format!("{package} no longer has an available update; rescan before fixing")
                })?;
            Ok(PackageChange {
                architecture: update.architecture.clone(),
                name: update.name.clone(),
                old_version: Some(update.old_version.clone()),
                new_version: Some(update.new_version.clone()),
                source: update.repo.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let result = backend.install(packages).await;
    history.finish_operation(TransactionType::Update, changes, result)
}

fn parse_compliance_framework(framework: &str) -> Result<ComplianceFramework> {
    match framework.to_ascii_lowercase().as_str() {
        "soc2" => Ok(ComplianceFramework::Soc2),
        "iso27001" => Ok(ComplianceFramework::Iso27001),
        "fedramp" => Ok(ComplianceFramework::Fedramp),
        "hipaa" => Ok(ComplianceFramework::Hipaa),
        "pci-dss" => Ok(ComplianceFramework::PciDss),
        _ => anyhow::bail!("Invalid compliance framework: {framework}"),
    }
}

fn validate_compliance_period_and_output(period: Option<&str>, output: &str) -> Result<()> {
    if let Some(period) = period {
        anyhow::ensure!(
            period.len() <= 64
                && period
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-'),
            "Invalid period format"
        );
    }
    crate::core::security::validate_relative_path(output)?;
    Ok(())
}

pub(crate) fn validate_compliance_export_inputs(
    framework: &str,
    period: Option<&str>,
    output: &str,
) -> Result<()> {
    let _ = parse_compliance_framework(framework)?;
    validate_compliance_period_and_output(period, output)
}

fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(path)
    }
}

fn verify_audit_export_dir_entry(path: &std::path::Path, meta: &std::fs::Metadata) -> Result<()> {
    anyhow::ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "Refusing to export audit evidence into non-directory or symlinked path: {}",
        style::sanitize_terminal_text(&path.display().to_string())
    );
    Ok(())
}

fn walk_safe_audit_export_dir(output: &std::path::Path, create: bool) -> Result<()> {
    use std::path::Component;

    let mut current = std::path::PathBuf::new();
    let mut missing = false;
    for component in output.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                current.push(component.as_os_str());
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                anyhow::bail!(
                    "Refusing parent traversal in audit export path: {}",
                    style::sanitize_terminal_text(&output.display().to_string())
                );
            }
            Component::Normal(part) => current.push(part),
        }

        if missing && !create {
            continue;
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => verify_audit_export_dir_entry(&current, &meta)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if create {
                    create_private_dir(&current)
                        .context("Failed to create audit export directory")?;
                } else {
                    missing = true;
                }
            }
            Err(error) => {
                return Err(error).context("Failed to inspect audit export path");
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_safe_audit_export_dir(output: &std::path::Path) -> Result<()> {
    walk_safe_audit_export_dir(output, false)
}

pub(crate) fn create_safe_audit_export_dir(output: &std::path::Path) -> Result<()> {
    walk_safe_audit_export_dir(output, true)
}

#[cfg(any(feature = "arch", test))]
fn print_upgrade_candidates(to_upgrade: &[String]) {
    println!(
        "{} Found {} packages to upgrade:\n",
        style::success("✓"),
        to_upgrade.len()
    );
    for pkg in to_upgrade {
        println!(
            "    {} {}",
            style::arrow("→"),
            style::package(&style::sanitize_terminal_text(pkg))
        );
    }
}

fn verify_export_audit_integrity(
    logger: &AuditLogger,
) -> Result<crate::core::security::audit::AuditIntegrityReport> {
    match logger.verify_integrity() {
        Ok(report) => Ok(report),
        Err(error) if error.is_not_found() => {
            Ok(crate::core::security::audit::AuditIntegrityReport {
                total_entries: 0,
                valid_entries: 0,
                chain_valid: true,
                first_invalid_entry: None,
                log_path: crate::core::paths::data_dir().join("audit/audit.jsonl"),
            })
        }
        Err(error) => {
            Err(error).context("Failed to verify audit log integrity for compliance export")
        }
    }
}

fn collect_export_audit_evidence(
    incomplete_marker: &std::path::Path,
    open: impl FnOnce() -> Result<Option<AuditLogger>>,
) -> Result<(
    crate::core::security::audit::AuditIntegrityReport,
    Vec<crate::core::security::audit::AuditEntry>,
)> {
    let Some(logger) = open()? else {
        crate::core::security::audit::ensure_complete_collection(incomplete_marker)
            .context("Cannot export compliance evidence: audit collection is incomplete")?;
        return Ok((
            crate::core::security::audit::AuditIntegrityReport {
                total_entries: 0,
                valid_entries: 0,
                chain_valid: true,
                first_invalid_entry: None,
                log_path: crate::core::paths::data_dir().join("audit/audit.jsonl"),
            },
            Vec::new(),
        ));
    };
    logger
        .ensure_complete_collection()
        .context("Cannot export compliance evidence: audit collection is incomplete")?;
    let integrity = verify_export_audit_integrity(&logger)?;
    anyhow::ensure!(
        integrity.is_valid(),
        "Cannot export compliance evidence: audit log integrity check failed (valid {}/{}, chain_valid={}, first_invalid={:?})",
        integrity.valid_entries,
        integrity.total_entries,
        integrity.chain_valid,
        integrity.first_invalid_entry
    );
    let (entries, _) = read_audit_entries(&logger, 1000, None)?;
    Ok((integrity, entries))
}

async fn export_compliance_typed(
    framework: ComplianceFramework,
    period: Option<String>,
    output: &str,
    ctx: &CliContext,
) -> Result<()> {
    validate_compliance_period_and_output(period.as_deref(), output)?;

    if framework != ComplianceFramework::Soc2 {
        anyhow::bail!(
            "{} compliance evidence export is not implemented in this build; \
             only 'soc2' generates evidence files",
            framework.as_str().to_uppercase()
        );
    }

    let output_dir = std::path::PathBuf::from(output);
    ensure_safe_audit_export_dir(&output_dir)?;

    if !ctx.json {
        println!(
            "{} Generating {} compliance evidence...\n",
            style::runtime("OMG"),
            framework.as_str().to_uppercase()
        );
    }

    let now = jiff::Timestamp::now();
    let export_id = format!("{}-{}", now.strftime("%Y%m%d_%H%M%S"), uuid::Uuid::new_v4());

    // Collect and serialize all SOC 2 evidence payloads in memory before
    // creating output_dir or writing any files, so mid-export failures never
    // leave partial evidence bundles on disk.

    // 1. Audit log (fail closed on incomplete collection or broken chain;
    // treat an absent audit.jsonl on a fresh system as valid empty).
    let incomplete_marker = crate::core::paths::data_dir().join("audit/incomplete");
    let (integrity, entries) = collect_export_audit_evidence(&incomplete_marker, || {
        AuditLogger::open_existing().context("Failed to open audit log for compliance export")
    })?;
    let audit_json = serde_json::to_vec_pretty(&entries)?;

    // 2 & 3. Vulnerability scan and SBOM from one consistent native assessment
    let generator = SbomGenerator::new().with_vulnerabilities(true);
    let (sbom, scan) = generator
        .generate_system_sbom_with_audit()
        .await
        .context("Failed to generate compliance scan and SBOM")?;
    let vuln_count: usize = scan.vulnerabilities.iter().map(|(_, v)| v.len()).sum();
    let scan_json = serde_json::to_vec_pretty(&scan)?;
    let sbom_json = serde_json::to_vec_pretty(&sbom)?;

    // 4. Configuration snapshot (`period` is an export label; audit log is capped at 1000 entries)
    let config_snapshot = serde_json::json!({
        "framework": "SOC2",
        "generated_at": now.to_string(),
        "period": period,
        "audit_log_entry_limit": 1000,
        "audit_integrity": {
            "valid": integrity.is_valid(),
            "chain_valid": integrity.chain_valid,
            "total_entries": integrity.total_entries,
            "valid_entries": integrity.valid_entries,
        },
        "policy": SecurityPolicy::load_default()
            .context("Failed to load security policy")?,
    });
    let config_json = serde_json::to_vec_pretty(&config_snapshot)?;

    // All evidence validated and serialized; now create output_dir and write.
    create_safe_audit_export_dir(&output_dir)?;

    let log_path = output_dir.join(format!("audit-log-{export_id}.json"));
    write_private_export(&log_path, &audit_json)?;

    let scan_path = output_dir.join(format!("vulnerability-scan-{export_id}.json"));
    write_private_export(&scan_path, &scan_json)?;

    let sbom_path = output_dir.join(format!("sbom-{export_id}.json"));
    write_private_export(&sbom_path, &sbom_json)?;

    let config_path = output_dir.join(format!("config-snapshot-{export_id}.json"));
    write_private_export(&config_path, &config_json)?;

    crate::core::usage::track_vulnerabilities_found(vuln_count as u64);
    crate::core::usage::track_sbom_generated();

    report_compliance_export(
        ctx,
        period.as_deref(),
        &output_dir,
        &log_path,
        &scan_path,
        &sbom_path,
        &config_path,
    );
    Ok(())
}

fn report_compliance_export(
    ctx: &CliContext,
    period: Option<&str>,
    output_dir: &std::path::Path,
    log_path: &std::path::Path,
    scan_path: &std::path::Path,
    sbom_path: &std::path::Path,
    config_path: &std::path::Path,
) {
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({
                "framework": "SOC2",
                "period": period,
                "output_dir": output_dir.display().to_string(),
                "files": {
                    "audit_log": log_path.display().to_string(),
                    "vulnerability_scan": scan_path.display().to_string(),
                    "sbom": sbom_path.display().to_string(),
                    "config_snapshot": config_path.display().to_string(),
                },
            })
        );
        return;
    }

    println!(
        "  {} Audit log: {}",
        style::success("✓"),
        style::sanitize_terminal_text(&log_path.display().to_string())
    );
    println!(
        "  {} Vulnerability scan: {}",
        style::success("✓"),
        style::sanitize_terminal_text(&scan_path.display().to_string())
    );
    println!(
        "  {} SBOM: {}",
        style::success("✓"),
        style::sanitize_terminal_text(&sbom_path.display().to_string())
    );
    println!(
        "  {} Configuration: {}",
        style::success("✓"),
        style::sanitize_terminal_text(&config_path.display().to_string())
    );

    println!(
        "\n{} Evidence exported to {}",
        style::success("✓"),
        style::sanitize_terminal_text(&output_dir.display().to_string())
    );
}

/// Check end-of-life status for installed runtimes.
///
/// Read-only report contract pinned by `tests/cli_behavior_inventory.tsv` and
/// QEMU output contracts: prints EOL/Ending Soon/Unknown classifications and
/// returns `Ok(())` (use `omg doctor --eol` for a non-zero health gate).
pub fn check_eol(ctx: &CliContext) -> Result<()> {
    check_eol_at(
        jiff::Timestamp::now(),
        crate::runtimes::probe_version,
        ctx.json,
    )
    .map(|_| ())
}

fn check_eol_at(
    now: jiff::Timestamp,
    probe_version: impl Fn(&str) -> Option<String>,
    json: bool,
) -> Result<usize> {
    if !json {
        println!("{} Checking runtime EOL status...\n", style::runtime("OMG"));
    }

    let findings = evaluate_eol_runtimes(now, probe_version)?;
    let mut issues = 0;
    let mut unknown = 0;

    if json {
        let mut runtimes = Vec::with_capacity(findings.len());
        for finding in &findings {
            let status = match finding.status {
                EolStatus::Unknown => {
                    unknown += 1;
                    "unknown"
                }
                EolStatus::Eol => {
                    issues += 1;
                    "eol"
                }
                EolStatus::EndingSoon => {
                    issues += 1;
                    "ending_soon"
                }
                EolStatus::Active => "active",
            };
            runtimes.push(serde_json::json!({
                "runtime": finding.runtime,
                "version": finding.version,
                "status": status,
                "eol_date": finding.eol_date,
            }));
        }
        println!(
            "{}",
            serde_json::json!({
                "runtimes": runtimes,
                "issues": issues,
                "unknown": unknown,
                "data_source": "endoflife.date",
            })
        );
        return Ok(issues);
    }

    for finding in &findings {
        let safe_version = style::sanitize_terminal_text(&finding.version);
        match finding.status {
            EolStatus::Unknown => {
                println!(
                    "  {} {} v{} - {}",
                    style::warning("?"),
                    style::runtime(finding.runtime),
                    style::version(&safe_version),
                    style::dim("Support data unavailable"),
                );
                unknown += 1;
            }
            EolStatus::Eol => {
                issues += 1;
                let eol_date = finding.eol_date.unwrap_or("unknown");
                println!(
                    "  {} {} v{} - {} (EOL: {eol_date})",
                    style::error("✗"),
                    style::runtime(finding.runtime),
                    style::version(&safe_version),
                    style::error("EOL"),
                );
            }
            EolStatus::EndingSoon => {
                issues += 1;
                let eol_date = finding.eol_date.unwrap_or("unknown");
                println!(
                    "  {} {} v{} - {} (EOL: {eol_date})",
                    style::warning("⚠"),
                    style::runtime(finding.runtime),
                    style::version(&safe_version),
                    style::warning("Ending Soon"),
                );
            }
            EolStatus::Active => {
                let eol_date = finding.eol_date.unwrap_or("unknown");
                println!(
                    "  {} {} v{} - {} (EOL: {eol_date})",
                    style::success("✓"),
                    style::runtime(finding.runtime),
                    style::version(&safe_version),
                    style::success("Active"),
                );
            }
        }
    }

    println!();
    if findings.is_empty() {
        println!("{}", style::dim("No managed runtimes were detected."));
    } else if issues == 0 && unknown == 0 {
        println!(
            "{} All runtimes are within support period.",
            style::success("✓")
        );
    } else if issues > 0 {
        println!(
            "{} {} runtime(s) need attention. Consider upgrading to supported versions.",
            style::warning("⚠"),
            issues
        );
    }
    if unknown > 0 {
        println!(
            "{} Support data unavailable for {unknown} runtime(s).",
            style::warning("?")
        );
    }

    println!("\n{} Data source: endoflife.date", style::dim("ℹ"));

    Ok(issues)
}

fn print_vulnerability_summary(total: usize, high: usize) {
    let summary = format!("Found {total} vulnerabilities ({high} high severity)");
    let (tone, badge) = if high > 0 {
        (ui::BadgeTone::Critical, "CRITICAL")
    } else {
        (ui::BadgeTone::Warning, "WARNING")
    };
    print!(
        "{}",
        ui::render_panel(tone, badge, "Vulnerabilities Detected", &summary, None)
    );
}

fn format_audit_severity_badge(severity: AuditSeverity) -> String {
    let sev_str = severity.to_string();
    match severity {
        AuditSeverity::Debug => ui::render_badge(ui::BadgeTone::Neutral, &sev_str),
        AuditSeverity::Info => ui::render_badge(ui::BadgeTone::Info, &sev_str),
        AuditSeverity::Warning => ui::render_badge(ui::BadgeTone::Warning, &sev_str),
        AuditSeverity::Error | AuditSeverity::Critical => {
            ui::render_badge(ui::BadgeTone::Critical, &sev_str)
        }
    }
}

fn format_finding_count_line(tone: ui::BadgeTone, label: &str, count: usize) -> String {
    if style::colors_enabled() {
        format!("  {} {count}", ui::render_badge(tone, label))
    } else {
        format!("  ● {count} {label}")
    }
}

fn format_finding_severity(severity: crate::core::security::secrets::SecretSeverity) -> String {
    let sev_str = severity.to_string();
    match severity {
        crate::core::security::secrets::SecretSeverity::Critical => {
            style::maybe_color(&sev_str, |t| t.red().bold().to_string())
        }
        crate::core::security::secrets::SecretSeverity::High => {
            style::maybe_color(&sev_str, |t| t.yellow().bold().to_string())
        }
        crate::core::security::secrets::SecretSeverity::Medium => {
            style::maybe_color(&sev_str, |t| t.cyan().to_string())
        }
        crate::core::security::secrets::SecretSeverity::Low => style::dim(&sev_str),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtimes::eol::version_components;

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_report_preserves_unknown_scope_and_sanitizes_findings_in_both_color_modes()
    -> Result<()> {
        const NAME: &str = "cli::security::tests::audit_report_preserves_unknown_scope_and_sanitizes_findings_in_both_color_modes";
        const MARKER: &str = "OMG_AUDIT_REPORT_FIXTURE";
        if std::env::var_os(MARKER).is_none() {
            for colors in ["never", "always"] {
                let mut command = tokio::process::Command::new(std::env::current_exe()?);
                command
                    .args(["--exact", NAME, "--nocapture", "--color", "never"])
                    .env(MARKER, "1")
                    .env("OMG_COLORS", colors)
                    .env_remove("NO_COLOR")
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true);
                let output =
                    tokio::time::timeout(std::time::Duration::from_secs(20), command.output())
                        .await??;
                let stdout = String::from_utf8(output.stdout)?;
                let stderr = String::from_utf8(output.stderr)?;
                anyhow::ensure!(
                    output.status.success(),
                    "audit report fixture failed: {stdout}\n{stderr}"
                );
                let combined = format!("{stdout}\n{stderr}");
                let text = console::strip_ansi_codes(&combined);
                assert_eq!(
                    text.matches("No vulnerabilities found in assessed packages.")
                        .count(),
                    1
                );
                assert!(
                    text.contains("Advisory coverage was not reported; package safety is unknown.")
                );
                assert!(text.contains("1 package(s) with unknown coverage"));
                assert_eq!(
                    text.matches("No findings were reported; advisory coverage is incomplete.")
                        .count(),
                    2
                );
                assert!(text.contains("Found 3 vulnerabilities (2 high severity)"));
                assert!(text.contains("[Score: 9.8]"));
                assert!(text.contains("[Advisory severity: Important]"));
                assert_eq!(
                    text.matches("https://www.cve.org/CVERecord?id=CVE-2026-1235")
                        .count(),
                    2
                );
                assert_eq!(
                    text.matches("https://example.invalid/native-advisory")
                        .count(),
                    2
                );
                assert!(!text.contains("http://example.invalid/unverified"));
                assert_eq!(
                    text.matches("[possible match; applicability unverified]")
                        .count(),
                    2
                );
                for injected in ["PKG-INJECT", "ID-INJECT", "SUMMARY-INJECT", "SCORE-INJECT"] {
                    assert!(
                        text.contains(injected),
                        "printable metadata must remain visible: {injected}"
                    );
                }
                assert!(
                    !combined.contains("\u{1b}]"),
                    "remote text must not emit an OSC control"
                );
                assert!(
                    !combined.contains('\u{7}'),
                    "remote text must not ring the terminal bell"
                );
                assert_eq!(combined.contains('\u{1b}'), colors == "always");
            }
            return Ok(());
        }
        use crate::core::security::scan::{
            AdvisoryReference, AdvisorySeverity, AuditCoverage, FindingApplicability,
            InstalledIdentity, NativeAdvisory, SecurityAuditResult, UnassessedPackage,
            Vulnerability,
        };
        let identity = InstalledIdentity {
            name: "fixture\u{1b}]52;c;PKG-INJECT\u{7}".into(),
            version: "1-1".into(),
            architecture: None,
        };
        let partial = AuditCoverage::Reported {
            assessed: vec![identity.clone()],
            unassessed: vec![UnassessedPackage {
                package: InstalledIdentity {
                    name: "custom".into(),
                    ..identity.clone()
                },
                reason: crate::core::security::vulnerability::UnknownCoverage::OriginUnestablished,
            }],
            sources: vec![crate::core::security::scan::AdvisoryProvenance::Osv {
                ecosystem: "Arch Linux:fixture".into(),
            }],
        };
        for coverage in [
            AuditCoverage::Unreported,
            partial.clone(),
            AuditCoverage::Reported {
                assessed: vec![identity.clone()],
                unassessed: Vec::new(),
                sources: vec![crate::core::security::scan::AdvisoryProvenance::Osv {
                    ecosystem: "Arch Linux:fixture".into(),
                }],
            },
        ] {
            display_security_audit(
                &SecurityAuditResult {
                    coverage,
                    total_vulnerabilities: 0,
                    high_severity: 0,
                    vulnerabilities: Vec::new(),
                },
                true,
            )
            .expect("zero findings must succeed for every advisory coverage scope");
        }
        let finding =
            |id: &str, score: Option<&str>, advisory_severity, applicability| Vulnerability {
                id: id.to_owned(),
                summary: "fixture summary\u{1b}]52;c;SUMMARY-INJECT\u{7}".into(),
                score: score.map(str::to_owned),
                advisory_severity,
                applicability,
                native_advisory: None,
                affected_installed: vec![identity.clone()],
            };
        let mut native = finding(
            "FEDORA-fixture",
            None,
            None,
            FindingApplicability::Applicable,
        );
        native.native_advisory = Some(NativeAdvisory {
            source: "dnf5".into(),
            advisory_nevra: "fixture-0:2-1.x86_64".into(),
            published_severity: "Unspecified".into(),
            description: "Local advisory fixture".into(),
            references: [
                "http://example.invalid/unverified",
                "https://example.invalid/native-advisory",
            ]
            .into_iter()
            .map(|url| AdvisoryReference {
                id: "fixture".into(),
                kind: "cve".into(),
                url: url.into(),
            })
            .collect(),
        });
        let result = SecurityAuditResult {
            coverage: partial,
            total_vulnerabilities: 3,
            high_severity: 2,
            vulnerabilities: vec![(
                "fixture\u{1b}]52;c;PKG-INJECT\u{7}".into(),
                vec![
                    finding(
                        "CVE-2026-1234\u{1b}]52;c;ID-INJECT\u{7}",
                        Some("9.8\u{1b}]52;c;SCORE-INJECT\u{7}"),
                        Some(AdvisorySeverity::Important),
                        FindingApplicability::Applicable,
                    ),
                    finding(
                        "CVE-2026-1235",
                        None,
                        Some(AdvisorySeverity::Important),
                        FindingApplicability::Possible,
                    ),
                    native,
                ],
            )],
        };
        result.validate()?;
        display_security_audit(&result, false)?;
        let error = display_security_audit(&result, true)
            .expect_err("findings must fail only when requested");
        assert_eq!(error.to_string(), "Vulnerability scan found 3 finding(s)");
        Ok(())
    }

    #[test]
    fn only_live_arch_can_enter_native_remediation() {
        use crate::package_managers::Backend;

        assert!(require_native_remediation(Backend::Arch).is_ok());
        for backend in [
            Backend::Mock,
            Backend::Debian,
            Backend::Fedora,
            Backend::MacOS,
        ] {
            assert!(require_native_remediation(backend).is_err());
        }
    }

    #[tokio::test]
    #[serial_test::serial(history_ownership)]
    async fn security_updates_reject_missing_version_metadata_before_install() -> Result<()> {
        use crate::package_managers::PackageManager;

        let directory = tempfile::tempdir()?;
        let history =
            crate::core::history::HistoryManager::new_in(directory.path().join("history.json"))?;
        let backend = crate::core::testing::TestPackageManager::new();
        backend.add_package("example", "2.0", "Example");

        let error = apply_security_updates(&backend, &history, &["example".to_string()])
            .await
            .expect_err("do not mutate without rollback metadata");

        assert!(error.to_string().contains("rescan before fixing"));
        assert!(!backend.is_installed("example").await?);
        assert!(history.load()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial(history_ownership)]
    async fn security_updates_propagate_history_failure() -> Result<()> {
        use crate::package_managers::{PackageManager, types::UpdateInfo};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        std::fs::create_dir(&path)?;
        let history = crate::core::history::HistoryManager::new_in(path)?;
        let backend = crate::core::testing::TestPackageManager::new();
        backend.add_package("example", "2.0", "Example");
        backend.set_updates(vec![UpdateInfo {
            architecture: None,
            name: "example".to_string(),
            old_version: "1.0".to_string(),
            new_version: "2.0".to_string(),
            repo: "core".to_string(),
        }]);

        let error = apply_security_updates(&backend, &history, &["example".to_string()])
            .await
            .expect_err("history failure must not report complete success");

        assert!(backend.is_installed("example").await?);
        assert!(error.to_string().contains("Package operation succeeded"));
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial(history_ownership)]
    async fn security_updates_record_one_update_with_rollback_versions() -> Result<()> {
        const NAME: &str =
            "cli::security::tests::security_updates_record_one_update_with_rollback_versions";
        const MARKER: &str = "OMG_SECURITY_UPDATE_HISTORY_CHILD";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return Ok(());
        }
        if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
            // Explicit history storage does not redirect the durable audit writer.
            // Scope its data directory in a child process, without mutating the
            // environment shared by other unit tests or repairing caller state.
            let directory = tempfile::tempdir()?;
            let mut command = tokio::process::Command::new(std::env::current_exe()?);
            command
                .args(["--exact", NAME, "--nocapture", "--color", "never"])
                .env(MARKER, "1")
                .env("OMG_DATA_DIR", directory.path())
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true);
            let child = command.output();
            let output = tokio::time::timeout(std::time::Duration::from_secs(20), child)
                .await
                .context("isolated security update fixture timed out")??;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            anyhow::ensure!(
                output.status.success(),
                "isolated security update failed: {}\n{stdout}\n{stderr}",
                output.status
            );
            anyhow::ensure!(
                stdout.lines().any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
                "isolated security update must execute exactly one passing test: {stdout}"
            );
            let logger = crate::core::security::audit::AuditLogger::new_in(
                directory.path().join("audit/audit.jsonl"),
            )?;
            let report = logger.verify_integrity()?;
            assert!(report.is_valid());
            assert_eq!(report.total_entries, 1);
            let entries = logger.get_recent(1)?;
            assert_eq!(
                entries[0].event_type,
                crate::core::security::audit::AuditEventType::PackageUpgrade
            );
            assert_eq!(entries[0].resource, "example");
            assert!(
                entries[0]
                    .description
                    .contains("Package operation Update: succeeded")
            );
            return Ok(());
        }
        use crate::core::history::{HistoryManager, TransactionType};
        use crate::core::testing::TestPackageManager;
        use crate::package_managers::types::UpdateInfo;

        let directory = tempfile::tempdir()?;
        let history = HistoryManager::new_in(directory.path().join("history.json"))?;
        let backend = TestPackageManager::new();
        backend.add_package("example", "2.0", "Example");
        backend.set_updates(vec![UpdateInfo {
            architecture: None,
            name: "example".to_string(),
            old_version: "1.0".to_string(),
            new_version: "2.0".to_string(),
            repo: "core".to_string(),
        }]);

        apply_security_updates(&backend, &history, &["example".to_string()]).await?;

        let transactions = history.load()?;
        assert_eq!(transactions.len(), 1);
        assert!(transactions[0].success);
        assert_eq!(transactions[0].transaction_type, TransactionType::Update);
        assert_eq!(transactions[0].changes.len(), 1);
        let change = &transactions[0].changes[0];
        assert_eq!(change.name, "example");
        assert_eq!(change.old_version.as_deref(), Some("1.0"));
        assert_eq!(change.new_version.as_deref(), Some("2.0"));
        assert_eq!(change.source, "core");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn security_exports_replace_permissive_files_with_private_atomic_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("export directory");
        let export = directory.path().join("audit.json");
        std::fs::write(&export, b"old").expect("seed export");
        std::fs::set_permissions(&export, std::fs::Permissions::from_mode(0o644))
            .expect("set permissive fixture mode");

        write_private_export(&export, b"new").expect("private export");

        assert_eq!(
            std::fs::metadata(&export)
                .expect("export metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&export).expect("export contents"), b"new");
    }

    #[test]
    fn severity_filter_returns_the_newest_matching_entries_with_total_count() {
        let directory = tempfile::tempdir().expect("audit directory");
        let mut logger =
            AuditLogger::new_in(directory.path().join("audit.jsonl")).expect("audit logger");
        logger
            .log(
                crate::core::security::audit::AuditEventType::ConfigChanged,
                AuditSeverity::Info,
                "config",
                "info-only",
            )
            .expect("info audit entry");
        for description in ["first", "second", "third"] {
            logger
                .log(
                    crate::core::security::audit::AuditEventType::PolicyViolation,
                    AuditSeverity::Error,
                    "policy",
                    description,
                )
                .expect("audit entry");
        }

        let (entries, total_matching) =
            read_audit_entries(&logger, 2, Some(AuditSeverity::Error)).expect("filtered entries");
        assert_eq!(total_matching, 3);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.description.as_str())
                .collect::<Vec<_>>(),
            ["third", "second"]
        );

        let (unfiltered, total_all) =
            read_audit_entries(&logger, 2, None).expect("unfiltered entries");
        assert_eq!(total_all, 4);
        assert_eq!(unfiltered.len(), 2);
    }

    #[test]
    fn license_machine_formats_include_package_rows() {
        let rows = vec![(
            "demo".to_string(),
            "MIT".to_string(),
            "1.2.3".to_string(),
            LicenseCategory::Permissive,
            false,
        )];

        let json = serialize_license_rows(LicenseOutputFormat::Json, &rows).expect("JSON report");
        let value: serde_json::Value = serde_json::from_slice(&json).expect("valid JSON");
        assert_eq!(value.as_array().map(Vec::len), Some(1));
        assert_eq!(value[0]["name"], "demo");

        let csv = serialize_license_rows(LicenseOutputFormat::Csv, &rows).expect("CSV report");
        let csv = String::from_utf8(csv).expect("UTF-8 CSV");
        assert!(csv.contains("Package,Version,License,Category"));
        assert!(csv.contains("demo,1.2.3,MIT,Permissive"));
    }

    #[test]
    fn unresolved_license_review_survives_inventory_and_all_exports() {
        let mut rows = Vec::new();
        for (name, license) in [
            ("mixed", "MIT AND LicenseRef-private"),
            ("native", "GPL2, LicenseRef-private"),
            ("exception", "MIT WITH AGPL-3.0"),
            ("known", "MIT OR Apache-2.0"),
        ] {
            let (category, review) = installed_license_assessment(license);
            rows.push((name.into(), license.into(), "1.0".into(), category, review));
        }
        assert_eq!(rows.iter().filter(|row| row.4).count(), 3);
        let json: serde_json::Value = serde_json::from_slice(
            &serialize_license_rows(LicenseOutputFormat::Json, &rows).unwrap(),
        )
        .unwrap();
        assert_eq!(json[0]["license"], "MIT AND LicenseRef-private");
        assert_eq!(json[0]["category"], "Permissive");
        assert_eq!(json[0]["unresolved_review"], true);
        assert_eq!(json[1]["category"], "Copyleft");
        assert_eq!(json[1]["unresolved_review"], true);
        assert_eq!(json[3]["unresolved_review"], false);
        let csv_bytes = serialize_license_rows(LicenseOutputFormat::Csv, &rows).unwrap();
        let mut reader = csv::Reader::from_reader(csv_bytes.as_slice());
        assert_eq!(reader.headers().unwrap().get(4), Some("UnresolvedReview"));
        let csv_rows = reader
            .records()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(csv_rows[0].get(2), Some("MIT AND LicenseRef-private"));
        assert_eq!(csv_rows[0].get(4), Some("true"));
        assert_eq!(csv_rows[3].get(4), Some("false"));
        let table =
            String::from_utf8(serialize_license_rows(LicenseOutputFormat::Table, &rows).unwrap())
                .unwrap();
        assert!(table.contains("mixed\t1.0\tMIT AND LicenseRef-private\tPermissive\ttrue"));
        assert!(table.contains("known\t1.0\tMIT OR Apache-2.0\tPermissive\tfalse"));
    }

    #[test]
    fn license_policy_checks_unfiltered_inventory_and_fails_on_violations() {
        let packages = vec![
            ("visible".to_string(), "MIT".to_string(), "1.0".to_string()),
            (
                "hidden".to_string(),
                "AGPL-3.0".to_string(),
                "1.0".to_string(),
            ),
        ];
        let policy = SecurityPolicy {
            allowed_licenses: vec!["MIT".to_string()],
            ..SecurityPolicy::default()
        };
        let violations = license_policy_violations(&packages, &policy);
        assert!(violations.iter().any(|(name, _, _)| name == "hidden"));
        assert!(enforce_license_policy(&violations).is_err());
    }

    #[test]
    fn explicitly_allowed_agpl_is_not_a_license_policy_violation() {
        let packages = vec![(
            "allowed".to_string(),
            "AGPL-3.0".to_string(),
            "1.0".to_string(),
        )];
        let policy = SecurityPolicy {
            allowed_licenses: vec!["AGPL-3.0".to_string()],
            ..SecurityPolicy::default()
        };
        assert!(license_policy_violations(&packages, &policy).is_empty());
    }

    #[test]
    fn separate_alpm_license_entries_all_must_be_allowed() {
        let packages = vec![(
            "dual-license".to_string(),
            "MIT, GPL-3.0".to_string(),
            "1.0".to_string(),
        )];
        let policy = SecurityPolicy {
            allowed_licenses: vec!["MIT".to_string()],
            ..SecurityPolicy::default()
        };

        let violations = license_policy_violations(&packages, &policy);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].0, "dual-license");
        assert!(enforce_license_policy(&violations).is_err());
    }

    #[test]
    fn vulnerability_findings_only_fail_when_requested() {
        assert!(enforce_scan_findings(2, false).is_ok());
        assert!(enforce_scan_findings(2, true).is_err());
        assert!(enforce_scan_findings(0, true).is_ok());
    }

    #[test]
    fn inventory_only_sbom_marks_skipped_advisories_in_exported_json() {
        let mut sbom: crate::core::security::Sbom = serde_json::from_value(serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
            "version": 1,
            "metadata": {
                "timestamp": "2026-09-22T00:00:00Z",
                "tools": [],
                "component": { "type": "operating-system", "name": "Arch Linux", "version": "rolling" }
            },
            "components": []
        }))
        .expect("minimal system SBOM");
        assert!(
            sbom_coverage_warning(&sbom).is_some(),
            "legacy SBOM metadata must not imply complete advisory coverage"
        );
        mark_inventory_only(&mut sbom).expect("inventory-only marker");
        let value = serde_json::to_value(sbom).expect("serialized SBOM");
        assert_eq!(
            value["metadata"]["component"]["properties"][0],
            serde_json::json!({ "name": "omg:advisory-scan", "value": "not-performed" })
        );
    }

    #[test]
    fn sbom_export_keeps_unknown_scope_visible_and_writes_only_private_reports() -> Result<()> {
        const NAME: &str = "cli::security::tests::sbom_export_keeps_unknown_scope_visible_and_writes_only_private_reports";
        if let Some(case) = std::env::var_os("OMG_SBOM_EXPORT_CASE") {
            let case = case.to_str().context("fixture case")?;
            let path = std::path::PathBuf::from(
                std::env::var_os("OMG_SBOM_EXPORT_PATH").context("fixture path")?,
            );
            let mut value = serde_json::json!({
                "bomFormat":"CycloneDX", "specVersion":"1.5", "version":1,
                "serialNumber":"urn:uuid:00000000-0000-0000-0000-000000000000",
                "metadata":{"timestamp":"2026-09-22T00:00:00Z", "tools":[],
                    "component":{"type":"operating-system", "name":"Arch Linux", "version":"rolling"}},
                "components":[{"type":"library", "name":"unestablished", "version":"1-1",
                    "bom-ref":"pkg:alpm/arch/unestablished@1-1"}]
            });
            if case == "findings" {
                value["vulnerabilities"] = serde_json::json!([{"id":"CVE-2026-1234",
                    "affects":[{"ref":"pkg:alpm/arch/unestablished@1-1"}]}]);
            }
            if case == "inventory-only" {
                value["metadata"]["component"]["properties"] = serde_json::json!([
                    {"name":"omg:advisory-coverage", "value":"not-performed"}
                ]);
            } else if case != "unreported" {
                value["metadata"]["component"]["properties"] = serde_json::json!([
                    {"name":"omg:advisory-coverage", "value":"reported"},
                    {"name":"omg:advisory-unknown-count", "value":if matches!(case,"complete"|"findings") {"0"} else {"1"}}
                ]);
            }
            let expected_scope = value["metadata"]["component"]["properties"].clone();
            let sbom = serde_json::from_value(value)?;
            let result = export_sbom_report(
                &SbomGenerator::new(),
                sbom,
                Some(path.to_string_lossy().into_owned()),
                case != "inventory-only",
                false,
            );
            if case == "write-failure" {
                result.expect_err("a directory is not a report destination");
                anyhow::ensure!(path.is_dir(), "invalid destination must survive");
            } else {
                result?;
                let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
                anyhow::ensure!(
                    report["components"][0]["name"] == "unestablished",
                    "installed identity was lost"
                );
                let properties = report["metadata"]["component"]["properties"].as_array();
                if case == "inventory-only" {
                    anyhow::ensure!(
                        properties.is_some_and(|rows| rows
                            .iter()
                            .any(|row| row["name"] == "omg:advisory-scan"
                                && row["value"] == "not-performed")),
                        "inventory-only marker was lost"
                    );
                }
                if case != "inventory-only" {
                    anyhow::ensure!(
                        report["metadata"]["component"]["properties"] == expected_scope,
                        "export changed the recorded advisory scope"
                    );
                }
                anyhow::ensure!(
                    (report["vulnerabilities"][0]["id"] == "CVE-2026-1234") == (case == "findings"),
                    "export changed the recorded findings"
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    anyhow::ensure!(
                        std::fs::metadata(&path)?.permissions().mode() & 0o777 == 0o600,
                        "SBOM report must remain private"
                    );
                }
            }
            return Ok(());
        }
        let owner = tempfile::tempdir()?;
        for (case, warning) in [
            ("unreported", Some("advisory coverage was not reported")),
            ("partial", Some("1 package(s) with unknown coverage")),
            ("complete", None),
            ("findings", None),
            ("inventory-only", Some("advisory matching was skipped")),
            ("write-failure", Some("1 package(s) with unknown coverage")),
        ] {
            let path = owner.path().join(case);
            if case == "write-failure" {
                std::fs::create_dir(&path)?;
            }
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture"])
                .env("OMG_SBOM_EXPORT_CASE", case)
                .env("OMG_SBOM_EXPORT_PATH", &path)
                .env("NO_COLOR", "1")
                .output()?;
            let diagnostic = format!(
                "{case}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            anyhow::ensure!(output.status.success(), "{diagnostic}");
            let stdout_str = std::str::from_utf8(&output.stdout)?;
            let stderr_str = std::str::from_utf8(&output.stderr)?;
            let text = console::strip_ansi_codes(stdout_str);
            let combined_raw = format!("{stdout_str}\n{stderr_str}");
            let combined_text = console::strip_ansi_codes(&combined_raw);
            anyhow::ensure!(
                text.contains("SBOM generated with 1 components") == (case != "write-failure"),
                "{diagnostic}"
            );
            anyhow::ensure!(
                text.contains("1 vulnerabilities included") == (case == "findings"),
                "{diagnostic}"
            );
            if let Some(warning) = warning {
                anyhow::ensure!(combined_text.contains(warning), "{diagnostic}");
            } else {
                anyhow::ensure!(
                    !combined_text.contains("does not establish safety"),
                    "{diagnostic}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn critical_secret_findings_fail_the_command() {
        use crate::core::security::secrets::{SecretFinding, SecretSeverity, SecretType};

        let result = crate::core::security::SecretScanResult::from_findings(vec![SecretFinding {
            secret_type: SecretType::PrivateKey,
            file_path: "fixture.env".to_string(),
            line_number: 1,
            redacted: "***".to_string(),
            severity: SecretSeverity::Critical,
        }]);

        let error = enforce_secret_scan_result(&result)
            .expect_err("critical leaked secrets must produce a failing exit status");
        assert!(error.to_string().contains("critical secret"));

        let high_result =
            crate::core::security::SecretScanResult::from_findings(vec![SecretFinding {
                secret_type: SecretType::SlackToken,
                file_path: "fixture.env".to_string(),
                line_number: 2,
                redacted: "***".to_string(),
                severity: SecretSeverity::High,
            }]);
        let high_err = enforce_secret_scan_result(&high_result)
            .expect_err("high leaked secrets must also fail closed");
        assert!(high_err.to_string().contains("high secret"));
    }

    #[test]
    fn fail_on_findings_rejects_incomplete_or_unreported_coverage() {
        use crate::core::security::scan::{
            AdvisoryProvenance, AuditCoverage, InstalledIdentity, SecurityAuditResult,
            UnassessedPackage,
        };
        use crate::core::security::vulnerability::UnknownCoverage;

        let complete = SecurityAuditResult {
            coverage: AuditCoverage::Reported {
                assessed: vec![InstalledIdentity {
                    name: "pkg".into(),
                    version: "1.0".into(),
                    architecture: None,
                }],
                unassessed: Vec::new(),
                sources: vec![AdvisoryProvenance::Osv {
                    ecosystem: "npm".into(),
                }],
            },
            total_vulnerabilities: 0,
            high_severity: 0,
            vulnerabilities: Vec::new(),
        };
        let unreported = SecurityAuditResult {
            coverage: AuditCoverage::Unreported,
            ..complete.clone()
        };
        let partial = SecurityAuditResult {
            coverage: AuditCoverage::Reported {
                assessed: Vec::new(),
                unassessed: vec![UnassessedPackage {
                    package: InstalledIdentity {
                        name: "pkg".into(),
                        version: "1.0".into(),
                        architecture: None,
                    },
                    reason: UnknownCoverage::EvidenceUnavailable,
                }],
                sources: Vec::new(),
            },
            ..complete.clone()
        };

        enforce_fail_on_findings_coverage(Some(&complete), Some((&complete, false)), true)
            .expect("complete coverage passes");
        enforce_fail_on_findings_coverage(Some(&unreported), Some((&partial, true)), false)
            .expect("non-strict scan does not fail on coverage");
        assert!(enforce_fail_on_findings_coverage(Some(&unreported), None, true).is_err());
        assert!(enforce_fail_on_findings_coverage(Some(&partial), None, true).is_err());
        assert!(
            enforce_fail_on_findings_coverage(Some(&complete), Some((&complete, true)), true)
                .is_err()
        );
        assert!(
            enforce_fail_on_findings_coverage(Some(&complete), Some((&partial, false)), true)
                .is_err()
        );
    }

    #[test]
    fn csv_cells_neutralize_spreadsheet_formulas() {
        assert_eq!(spreadsheet_safe_cell("=cmd()"), "'=cmd()");
        assert_eq!(spreadsheet_safe_cell("+1"), "'+1");
        assert_eq!(spreadsheet_safe_cell("-2"), "'-2");
        assert_eq!(spreadsheet_safe_cell("@sum"), "'@sum");
        assert_eq!(spreadsheet_safe_cell("\t=cmd()"), "'\t=cmd()");
        assert_eq!(spreadsheet_safe_cell("\r+1"), "'\r+1");
        assert_eq!(spreadsheet_safe_cell("  =cmd()"), "'  =cmd()");
        assert_eq!(spreadsheet_safe_cell("normal"), "normal");
        assert_eq!(spreadsheet_safe_cell("  normal"), "  normal");
    }

    #[test]
    fn native_license_assignment_join_keeps_category_and_export_metadata() {
        // Actual ALPM libidn2 assignment spellings, joined by the inventory caller.
        let display = ["GPL2", "LGPL3"].join(", ");
        assert_eq!(
            classify_license_expression(&display),
            LicenseCategory::Unknown
        );
        let (category, review) = installed_license_assessment(&display);
        assert_eq!(category, LicenseCategory::Copyleft);
        let rows = vec![(
            "libidn2".into(),
            display,
            "2.3.8-1".into(),
            category,
            review,
        )];
        let json: serde_json::Value = serde_json::from_slice(
            &serialize_license_rows(LicenseOutputFormat::Json, &rows).unwrap(),
        )
        .unwrap();
        assert_eq!(json[0]["license"], "GPL2, LGPL3");
        assert_eq!(json[0]["category"], "Copyleft");
        let csv =
            String::from_utf8(serialize_license_rows(LicenseOutputFormat::Csv, &rows).unwrap())
                .unwrap();
        assert!(csv.contains("libidn2,2.3.8-1,\"GPL2, LGPL3\",Copyleft"));
        assert_eq!(
            installed_license_assessment("MIT, AGPL3+").0,
            LicenseCategory::StrongCopyleft
        );
        assert_eq!(
            installed_license_assessment("MIT, "),
            (LicenseCategory::Unknown, true)
        );
    }

    #[test]
    fn advisory_identifier_boundaries_and_with_base_are_preserved() {
        for license in [
            "LicenseRef-GPL",
            "Apache-custom",
            "BSD-custom",
            "MIT++",
            "GPL2++",
            "MIT & GPL2",
        ] {
            assert_eq!(
                classify_license_expression(license),
                LicenseCategory::Unknown,
                "{license}"
            );
        }
        assert_eq!(
            classify_license_expression("MIT WITH AGPL-3.0"),
            LicenseCategory::Permissive
        );
        for operator in ["AND", "OR"] {
            let expression = format!("DocumentRef-x:LicenseRef-private {operator} GPL2");
            assert_eq!(
                classify_license_expression(&expression),
                LicenseCategory::Copyleft
            );
        }
    }

    #[test]
    fn limited_is_not_classified_as_mit() {
        assert_eq!(
            classify_license_expression("LIMITED"),
            LicenseCategory::Unknown
        );
        assert_eq!(
            classify_license_expression("MIT"),
            LicenseCategory::Permissive
        );
        assert_eq!(
            classify_license_expression("MIT OR Apache-2.0"),
            LicenseCategory::Permissive
        );
        assert_eq!(
            classify_license_expression("AGPL-3.0"),
            LicenseCategory::StrongCopyleft
        );
        assert_eq!(
            classify_license_expression("GPL-2.0"),
            LicenseCategory::Copyleft
        );
    }

    #[test]
    fn slsa_check_fails_when_artifact_signature_is_unverified() {
        let base = crate::core::security::slsa::SlsaVerificationResult {
            verified: false,
            slsa_level: crate::core::security::SlsaLevel::None,
            transparency_log_entry: None,
            builder_id: None,
            build_timestamp: None,
            error: Some("no attestation".into()),
        };
        let err = finish_slsa_verification(&base, false)
            .expect_err("unverified artifact signature must fail the command");
        assert!(
            err.to_string()
                .contains("Artifact signature verification failed"),
            "got: {err}"
        );
        assert!(
            err.to_string().contains("no attestation"),
            "failure reason must be preserved, got: {err}"
        );

        let mut verified = base.clone();
        verified.verified = true;
        verified.error = None;
        assert!(finish_slsa_verification(&verified, false).is_ok());
        assert!(finish_slsa_verification(&verified, true).is_ok());

        let mut missing_reason = base;
        missing_reason.error = None;
        let err = finish_slsa_verification(&missing_reason, true)
            .expect_err("unverified without details still fails in JSON mode");
        assert!(
            err.to_string()
                .contains("Artifact signature verification failed")
        );
    }

    #[test]
    fn audit_integrity_failure_is_an_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("audit.jsonl");
        let mut logger = AuditLogger::new_in(&log_path)?;
        let event = crate::core::security::audit::AuditEventType::ConfigChanged;
        assert!(
            logger
                .log(event, AuditSeverity::Info, "cfg", "initial")
                .is_ok()
        );
        assert!(verify_audit_logger(&logger, false).is_ok());
        assert!(verify_audit_logger(&logger, true).is_ok());

        let contents = std::fs::read_to_string(&log_path)?;
        std::fs::write(&log_path, contents.replace("initial", "tampered"))?;
        let err = verify_audit_logger(&logger, false)
            .expect_err("broken audit chain must fail the command");
        assert!(err.to_string().contains("integrity FAILED"));
        let err_json = verify_audit_logger(&logger, true)
            .expect_err("broken audit chain must fail in JSON mode");
        assert!(err_json.to_string().contains("integrity FAILED"));
        Ok(())
    }

    #[test]
    fn version_components_parse_numeric_prefixes_only() {
        assert_eq!(version_components("3.13.1-1"), vec![3, 13, 1]);
        assert_eq!(version_components("1.20"), vec![1, 20]);
        assert_eq!(version_components("20.10.0"), vec![20, 10, 0]);
        assert_eq!(version_components("v22"), vec![22]);
        assert_eq!(version_components("lts/hydrogen"), Vec::<u64>::new());
    }

    #[test]
    fn eol_prefix_match_never_confuses_component_boundaries() {
        // Python 3.13 must not match a hypothetical [3, 1] row, and Go 1.30
        // must not match a [1, 3] row: component-wise starts_with is exact.
        let installed = crate::runtimes::eol::version_components("3.13.2");
        assert!(installed.starts_with(&[3, 13][..]));
        assert!(!installed.starts_with(&[3, 1][..]));

        let go = crate::runtimes::eol::version_components("1.30.1");
        assert!(go.starts_with(&[1, 30][..]));
        assert!(!go.starts_with(&[1, 3][..]));
    }

    #[test]
    fn check_eol_counts_runtimes_ending_within_the_warning_window() -> Result<()> {
        let node = |runtime: &str| (runtime == "node").then(|| "16.1.0".to_owned());

        assert_eq!(
            check_eol_at("2022-11-01T00:00:00Z".parse()?, node, false)?,
            0
        );
        assert_eq!(
            check_eol_at("2023-06-01T00:00:00Z".parse()?, node, false)?,
            1
        );
        assert_eq!(
            check_eol_at("2023-10-01T00:00:00Z".parse()?, node, true)?,
            1
        );
        assert_eq!(
            check_eol_at("2022-11-01T00:00:00Z".parse()?, node, true)?,
            0
        );
        assert_eq!(
            check_eol_at("2023-06-01T00:00:00Z".parse()?, node, true)?,
            1
        );
        let unknown = |runtime: &str| (runtime == "node").then(|| "99.0.0".to_owned());
        assert_eq!(
            check_eol_at("2023-10-01T00:00:00Z".parse()?, unknown, true)?,
            0
        );
        Ok(())
    }

    #[test]
    fn parse_eol_timestamp_accepts_iso_dates() {
        let ts = crate::runtimes::eol::parse_eol_timestamp("2025-04-30").expect("valid EOL date");
        assert!(ts.as_second() > 0);
    }

    #[test]
    fn parse_eol_timestamp_rejects_garbage() {
        let err = crate::runtimes::eol::parse_eol_timestamp("not-a-date")
            .expect_err("garbage must fail closed");
        assert!(err.to_string().contains("Invalid EOL date"), "got: {err}");
    }

    #[test]
    #[cfg(not(feature = "arch"))]
    fn auto_fix_update_check_without_arch_fails() {
        let error = package_has_available_update("bash")
            .expect_err("auto-fix must not treat missing update checks as unfixable");
        assert!(
            error.to_string().contains("without the Arch backend"),
            "got: {error}"
        );
    }

    #[test]
    fn license_scan_without_arch_fails() {
        let error = license_scan_requires_arch()
            .expect_err("license scan must not treat a missing backend as zero packages");
        assert!(
            error
                .to_string()
                .contains("not available without the Arch backend"),
            "got: {error}"
        );
    }

    #[test]
    fn auto_fix_upgrade_without_arch_fails() {
        let error = fix_requires_arch()
            .expect_err("auto-fix must not report success when it cannot upgrade");
        assert!(
            error.to_string().contains("without the Arch backend"),
            "got: {error}"
        );
    }

    #[cfg(not(feature = "arch"))]
    #[tokio::test]
    async fn auto_fix_without_arch_fails_before_scanning() {
        let error = fix_vulnerabilities_typed(
            true,
            true,
            crate::core::security::scan::MinimumSeverity::High,
            &CliContext { json: false },
        )
        .await
        .expect_err("unsupported backend must fail before scanning");
        assert!(
            error.to_string().contains("without the Arch backend"),
            "got: {error}"
        );
    }

    #[test]
    fn compliance_export_inputs_reject_unsafe_paths_and_periods() {
        assert!(
            validate_compliance_export_inputs("soc2", Some("2025-Q4"), "audit-evidence").is_ok()
        );
        assert!(
            validate_compliance_export_inputs("soc2", Some("2025/04"), "audit-evidence").is_err()
        );
        assert!(validate_compliance_export_inputs("soc2", None, "/tmp/evidence").is_err());
        assert!(validate_compliance_export_inputs("unknown", None, "audit-evidence").is_err());
    }
    #[test]
    fn audit_coverage_warning_flags_unreported_and_partial_scopes() {
        use crate::core::security::scan::{AuditCoverage, InstalledIdentity, UnassessedPackage};
        let coverage = AuditCoverage::Reported {
            assessed: Vec::new(),
            unassessed: vec![UnassessedPackage {
                package: InstalledIdentity {
                    name: "custom".into(),
                    version: "1".into(),
                    architecture: None,
                },
                reason: crate::core::security::vulnerability::UnknownCoverage::OriginUnestablished,
            }],
            sources: Vec::new(),
        };
        let warning = audit_coverage_warning(&coverage).expect("unknown scope must be explicit");
        assert!(
            warning.contains("1 package(s) with unknown coverage"),
            "{warning}"
        );
        assert!(audit_coverage_warning(&AuditCoverage::Unreported).is_some());
        assert!(
            audit_coverage_warning(&AuditCoverage::Reported {
                assessed: Vec::new(),
                unassessed: Vec::new(),
                sources: Vec::new()
            })
            .is_none()
        );
    }

    #[test]
    fn remediation_findings_separates_applicable_from_possible_matches() {
        use crate::core::security::scan::{FindingApplicability, MinimumSeverity, Vulnerability};
        let possible = Vulnerability {
            id: "possible".into(),
            summary: "source identity is not established".into(),
            score: Some("9.8".into()),
            advisory_severity: None,
            native_advisory: None,
            affected_installed: Vec::new(),
            applicability: FindingApplicability::Possible,
        };
        let mut applicable = possible.clone();
        applicable.id = "applicable".into();
        applicable.applicability = FindingApplicability::Applicable;
        let findings = [possible, applicable];
        let (automatic, manual) = remediation_findings(&findings, MinimumSeverity::High);
        assert_eq!(automatic, ["applicable"]);
        assert_eq!(manual, ["possible"]);
        assert!(
            enforce_scan_findings(findings.len(), true).is_err(),
            "possible findings remain in --fail-on-findings totals"
        );
    }

    #[test]
    #[serial_test::serial]
    fn lipgloss_security_formatters_cover_all_severities_and_color_modes() {
        use crate::core::security::secrets::SecretSeverity;

        print_vulnerability_summary(2, 1);
        print_vulnerability_summary(2, 0);

        for sev in [
            AuditSeverity::Debug,
            AuditSeverity::Info,
            AuditSeverity::Warning,
            AuditSeverity::Error,
            AuditSeverity::Critical,
        ] {
            assert!(!format_audit_severity_badge(sev).is_empty());
        }

        temp_env::with_var("NO_COLOR", Some("1"), || {
            assert_eq!(
                format_finding_count_line(ui::BadgeTone::Critical, "CRITICAL", 2),
                "  ● 2 CRITICAL"
            );
        });
        temp_env::with_vars(
            [("NO_COLOR", None::<&str>), ("OMG_COLORS", Some("always"))],
            || {
                let colored = format_finding_count_line(ui::BadgeTone::Warning, "HIGH", 3);
                assert!(colored.contains("HIGH") && colored.contains('3'));
                for sev in [
                    SecretSeverity::Critical,
                    SecretSeverity::High,
                    SecretSeverity::Medium,
                    SecretSeverity::Low,
                ] {
                    assert!(!format_finding_severity(sev).is_empty());
                }
            },
        );
    }

    #[tokio::test]
    async fn export_compliance_rejects_unimplemented_framework_without_creating_dir() {
        let rel = format!("target/tmp-compliance-test-{}", std::process::id());
        let ctx = crate::cli::CliContext { json: false };
        let err = export_compliance_typed(ComplianceFramework::Iso27001, None, &rel, &ctx)
            .await
            .expect_err("unimplemented framework must fail");
        assert!(err.to_string().contains("not implemented"));
        assert!(
            !std::path::Path::new(&rel).exists(),
            "output directory must not be created for unimplemented frameworks"
        );
    }

    #[test]
    fn render_package_version_check_covers_json_and_human_outputs() {
        use crate::core::security::vulnerability::LocalPolicyVerdict;

        let cves = vec!["CVE-2026-9999".to_string()];
        let findings = vec![("GHSA-test-1", "test summary", cves.as_slice())];
        let gaps = vec!["partial-feed".to_string()];

        render_package_version_check(
            &CoordinateDisplay {
                ecosystem: "npm",
                name: "demo",
                version: "1.0.0",
                allowed: true,
                verdict: LocalPolicyVerdict::Allow,
                findings: &[],
                gaps: &[],
            },
            &serde_json::json!({"policy_verdict": "allow"}),
            true,
        )
        .expect("allowed JSON coordinate must succeed");

        let err = render_package_version_check(
            &CoordinateDisplay {
                ecosystem: "npm",
                name: "demo",
                version: "1.0.0",
                allowed: false,
                verdict: LocalPolicyVerdict::RejectExploited,
                findings: &findings,
                gaps: &gaps,
            },
            &serde_json::json!({"policy_verdict": "reject_exploited"}),
            false,
        )
        .expect_err("disallowed coordinate must fail");
        assert!(err.to_string().contains("did not clear"));
    }

    #[test]
    fn render_scan_results_and_audit_references_cover_error_and_json_paths() {
        use crate::core::security::scan::{
            AdvisoryReference, AuditCoverage, FindingApplicability, InstalledIdentity,
            NativeAdvisory, SecurityAuditResult, Vulnerability,
        };

        let json_ctx = CliContext { json: true };
        let err = render_scan_results(
            &json_ctx,
            false,
            Err(anyhow::anyhow!("sys down")),
            Err(anyhow::anyhow!("proj down")),
        )
        .expect_err("system error must propagate");
        assert!(err.to_string().contains("System advisory scan failed"));

        let clean = SecurityAuditResult {
            coverage: AuditCoverage::Reported {
                assessed: vec![InstalledIdentity {
                    name: "pkg".into(),
                    version: "1.0".into(),
                    architecture: None,
                }],
                unassessed: Vec::new(),
                sources: Vec::new(),
            },
            total_vulnerabilities: 0,
            high_severity: 0,
            vulnerabilities: Vec::new(),
        };
        let human_ctx = CliContext { json: false };
        let err = render_scan_results(
            &human_ctx,
            false,
            Ok(clean.clone()),
            Err(anyhow::anyhow!("project unavailable")),
        )
        .expect_err("project error must propagate");
        assert!(err.to_string().contains("Project advisory scan failed"));

        let unreported = SecurityAuditResult {
            coverage: AuditCoverage::Unreported,
            total_vulnerabilities: 0,
            high_severity: 0,
            vulnerabilities: Vec::new(),
        };
        assert!(render_scan_results(&human_ctx, true, Ok(unreported), Ok(None)).is_err());

        enforce_fail_on_findings_coverage(None, Some((&clean, false)), true)
            .expect("complete project coverage passes");
        assert!(enforce_fail_on_findings_coverage(None, Some((&clean, true)), true).is_err());

        let mut with_omg_ref = clean;
        with_omg_ref.total_vulnerabilities = 1;
        with_omg_ref.vulnerabilities.push((
            "pkg".into(),
            vec![Vulnerability {
                id: "CVE-2026-4242".into(),
                summary: "fixture".into(),
                score: None,
                advisory_severity: None,
                applicability: FindingApplicability::Applicable,
                native_advisory: Some(NativeAdvisory {
                    source: "dnf5".into(),
                    advisory_nevra: "pkg-0:1-1.x86_64".into(),
                    published_severity: "High".into(),
                    description: "desc".into(),
                    references: vec![AdvisoryReference {
                        id: "omg-1".into(),
                        kind: "OMG Security".into(),
                        url: "https://security.getomg.dev/advisories/omg-1".into(),
                    }],
                }),
                affected_installed: Vec::new(),
            }],
        ));
        print_security_audit(&with_omg_ref);
    }

    #[test]
    fn policy_licenses_secrets_and_upgrades_helpers_cover_all_variants() {
        use crate::core::security::policy::AdvisoryRequirement;
        use crate::core::security::secrets::SecretScanResult;

        let mut policy = SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::FreshSnapshot,
            ..Default::default()
        };
        policy.arch_advisory_repositories.insert("core".into());
        policy.arch_advisory_repositories.insert("extra".into());
        render_policy(&policy);

        let err = enforce_secret_scan_result(&SecretScanResult {
            total_findings: 2,
            critical_count: 1,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            findings: Vec::new(),
        })
        .expect_err("critical + high must fail");
        assert!(err.to_string().contains("1 critical secret and 1 high"));

        for category in [
            LicenseCategory::Permissive,
            LicenseCategory::Copyleft,
            LicenseCategory::StrongCopyleft,
            LicenseCategory::Proprietary,
            LicenseCategory::Unknown,
        ] {
            assert!(!license_color(category).is_empty());
        }
        assert_eq!(
            installed_license_assessment(""),
            (LicenseCategory::Unknown, true)
        );
        assert_eq!(
            installed_license_assessment("MIT, "),
            (LicenseCategory::Unknown, true)
        );
        render_license_policy_violations(1, &[]);
        render_license_policy_violations(
            1,
            &[("badpkg".into(), "GPL-3.0".into(), "Not in allowed list")],
        );
        print_upgrade_candidates(&["openssl".into()]);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_package_version_with_covers_loopback_assessment() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let now = jiff::Timestamp::now();
        let body = serde_json::json!({
            "schema_version": 2,
            "results": [{
                "package": { "ecosystem": "npm", "name": "demo", "version": "1.0.0" },
                "status": "matched",
                "policy_verdict": "warn_vulnerable",
                "gaps": ["partial-gap"],
                "findings": [{
                    "id": "GHSA-test-1",
                    "kind": "vulnerability",
                    "summary": "Demo issue",
                    "severity": "HIGH",
                    "aliases": ["CVE-2026-1111"],
                    "fixed_versions": ["1.0.1"],
                    "in_kev": false,
                    "in_euvd": false,
                    "in_zero_day": false
                }],
                "source": { "mode": "local_index", "evaluated_at": now }
            }]
        })
        .to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await.expect("read req");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write resp");
        });

        let scanner =
            crate::core::security::vulnerability::VulnerabilityScanner::with_local_assess_endpoint(
                format!("http://{addr}/v2/packages/assess/local"),
                "npm".to_string(),
            );
        let err = check_package_version_with(&scanner, "npm", "demo", "1.0.0", false)
            .await
            .expect_err("warn_vulnerable is not allowed");
        assert!(err.to_string().contains("did not clear"));
        server.await.expect("server");

        #[cfg(feature = "arch")]
        {
            let err = temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                package_has_available_update("bash")
            })
            .expect_err("mock backend must refuse native update check");
            assert!(err.to_string().contains("require an Arch host"));
        }
    }

    #[test]
    fn verify_audit_log_with_checks_explicit_incomplete_marker_and_logger_states() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("incomplete");
        let human_ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };

        // Absent audit log without incomplete marker succeeds in both modes.
        verify_audit_log_with(&marker, &human_ctx, || Ok(None))?;
        verify_audit_log_with(&marker, &json_ctx, || Ok(None))?;

        // Absent audit log WITH incomplete marker fails closed without touching global data_dir.
        std::fs::write(&marker, b"incomplete")?;
        assert!(verify_audit_log_with(&marker, &human_ctx, || Ok(None)).is_err());
        std::fs::remove_file(&marker)?;

        // Existing logger with missing audit.jsonl reports clean empty state.
        let mut logger = AuditLogger::new_in(dir.path().join("audit.jsonl"))?;
        let (missing_entries, missing_total) = read_audit_entries(&logger, 10, None)?;
        assert!(missing_entries.is_empty());
        assert_eq!(missing_total, 0);
        verify_audit_logger(&logger, false)?;
        verify_audit_logger(&logger, true)?;
        let empty = verify_export_audit_integrity(&logger)?;
        assert_eq!(empty.total_entries, 0);

        let event = crate::core::security::audit::AuditEventType::ConfigChanged;
        assert!(
            logger
                .log(event, AuditSeverity::Info, "seed", "cfg")
                .is_ok()
        );
        let valid = verify_export_audit_integrity(&logger)?;
        assert_eq!(valid.total_entries, 1);

        let dir_as_log = dir.path().join("dir-audit.jsonl");
        let broken_logger = AuditLogger::new_in(&dir_as_log)?;
        std::fs::create_dir(&dir_as_log)?;
        assert!(verify_export_audit_integrity(&broken_logger).is_err());
        Ok(())
    }

    #[test]
    fn compliance_export_dir_guard_rejects_files_and_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = std::fs::canonicalize(dir.path())?;
        let new_subdir = root.join("fresh/nested");
        assert!(ensure_safe_audit_export_dir(&new_subdir).is_ok());
        assert!(!root.join("fresh").exists());
        assert!(ensure_safe_audit_export_dir(&root).is_ok());
        assert!(
            ensure_safe_audit_export_dir(std::path::Path::new("./nonexistent-rel-audit")).is_ok()
        );

        let traversal_err = ensure_safe_audit_export_dir(std::path::Path::new("a/../b"))
            .expect_err("parent traversal must be rejected");
        assert!(traversal_err.to_string().contains("parent traversal"));

        let file_path = root.join("regular-file");
        std::fs::write(&file_path, b"x")?;
        let err = ensure_safe_audit_export_dir(&file_path)
            .expect_err("regular file must not be accepted as export dir");
        assert!(err.to_string().contains("non-directory or symlinked path"));
        let nested_under_file = ensure_safe_audit_export_dir(&file_path.join("nested"))
            .expect_err("regular file ancestor must be rejected");
        assert!(
            nested_under_file
                .to_string()
                .contains("non-directory or symlinked path")
        );

        let too_long = root.join("a".repeat(300));
        let err = ensure_safe_audit_export_dir(&too_long)
            .expect_err("non-NotFound symlink_metadata error must propagate");
        assert!(
            err.to_string()
                .contains("Failed to inspect audit export path")
        );

        let created = root.join("private-parent/private-child");
        create_safe_audit_export_dir(&created)?;
        assert!(created.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for created_dir in [root.join("private-parent"), created] {
                assert_eq!(
                    std::fs::metadata(&created_dir)?.permissions().mode() & 0o777,
                    0o700
                );
            }
        }

        #[cfg(unix)]
        {
            let target = root.join("real-dir");
            std::fs::create_dir(&target)?;
            let link = root.join("link-dir");
            std::os::unix::fs::symlink(&target, &link)?;
            let err =
                ensure_safe_audit_export_dir(&link).expect_err("symlinked dir must be rejected");
            assert!(err.to_string().contains("non-directory or symlinked path"));
            let nested_err = create_safe_audit_export_dir(&link.join("nested/export"))
                .expect_err("symlinked ancestor must be rejected before creating subdirs");
            assert!(
                nested_err
                    .to_string()
                    .contains("non-directory or symlinked path")
            );
            assert!(!target.join("nested").exists());
        }
        Ok(())
    }

    #[test]
    fn collect_export_audit_evidence_handles_absent_valid_incomplete_and_tampered_logs()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("incomplete");

        let (empty_report, empty_entries) = collect_export_audit_evidence(&marker, || Ok(None))?;
        assert!(empty_report.is_valid());
        assert_eq!(empty_report.total_entries, 0);
        assert!(empty_entries.is_empty());

        std::fs::write(&marker, b"incomplete")?;
        let incomplete_err = collect_export_audit_evidence(&marker, || Ok(None))
            .expect_err("absent log with incomplete marker must fail closed");
        assert!(incomplete_err.to_string().contains("incomplete"));
        std::fs::remove_file(&marker)?;

        let log_path = dir.path().join("audit.jsonl");
        let mut logger = AuditLogger::new_in(&log_path)?;
        logger
            .log(
                crate::core::security::audit::AuditEventType::ConfigChanged,
                AuditSeverity::Info,
                "cfg",
                "initial",
            )
            .expect("log audit entry");
        let (valid_report, entries) = collect_export_audit_evidence(&marker, || Ok(Some(logger)))?;
        assert!(valid_report.is_valid());
        assert_eq!(valid_report.total_entries, 1);
        assert_eq!(entries.len(), 1);

        let contents = std::fs::read_to_string(&log_path)?;
        std::fs::write(&log_path, contents.replace("initial", "tampered"))?;
        let tampered_logger = AuditLogger::new_in(&log_path)?;
        let integrity_err = collect_export_audit_evidence(&marker, || Ok(Some(tampered_logger)))
            .expect_err("tampered audit log must fail compliance export");
        assert!(integrity_err.to_string().contains("integrity check failed"));
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn export_compliance_and_view_audit_log_open_existing_without_creating_audit_dir() -> Result<()>
    {
        struct CwdGuard(std::path::PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let data_dir = tempfile::tempdir()?;
        let config_dir = tempfile::tempdir()?;
        let work_dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(data_dir.path(), std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(config_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }

        let original_cwd = std::env::current_dir()?;
        std::env::set_current_dir(work_dir.path())?;
        let _cwd_guard = CwdGuard(original_cwd);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let human_ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };

        let (empty_entries, empty_total) = read_existing_audit_entries(20, None, || Ok(None))?;
        assert!(empty_entries.is_empty() && empty_total == 0);

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                (
                    "OMG_DATA_DIR",
                    Some(data_dir.path().to_str().expect("utf8")),
                ),
                (
                    "OMG_CONFIG_DIR",
                    Some(config_dir.path().to_str().expect("utf8")),
                ),
            ],
            || -> Result<()> {
                view_audit_log_typed(None, None, None, &human_ctx)?;
                view_audit_log_typed(None, None, None, &json_ctx)?;
                assert!(
                    !data_dir.path().join("audit").exists(),
                    "read-only audit log view must not create audit directory"
                );

                rt.block_on(export_compliance_typed(
                    ComplianceFramework::Soc2,
                    Some("2026-Q1".to_string()),
                    "nested/soc2-export",
                    &json_ctx,
                ))
                .expect("export compliance");

                let export_dir = work_dir.path().join("nested/soc2-export");
                assert!(export_dir.is_dir());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    assert_eq!(
                        std::fs::metadata(&export_dir)?.permissions().mode() & 0o777,
                        0o700
                    );
                }
                assert_eq!(std::fs::read_dir(&export_dir)?.count(), 4);
                Ok(())
            },
        )
        .expect("open existing audit without creating dir");
        Ok(())
    }

    #[test]
    fn typed_enum_conversions_and_parsers_cover_all_variants() -> Result<()> {
        use crate::core::security::scan::MinimumSeverity;
        use crate::core::security::vulnerability::LocalPolicyVerdict;

        for (arg, expected) in [
            (AuditLogSeverity::Debug, AuditSeverity::Debug),
            (AuditLogSeverity::Info, AuditSeverity::Info),
            (AuditLogSeverity::Warning, AuditSeverity::Warning),
            (AuditLogSeverity::Error, AuditSeverity::Error),
            (AuditLogSeverity::Critical, AuditSeverity::Critical),
        ] {
            assert_eq!(audit_severity_from_arg(arg), expected);
        }

        assert!(matches!(
            min_severity_from_arg(VulnerabilitySeverity::Low),
            MinimumSeverity::Low
        ));
        assert!(matches!(
            min_severity_from_arg(VulnerabilitySeverity::Medium),
            MinimumSeverity::Medium
        ));
        assert!(matches!(
            min_severity_from_arg(VulnerabilitySeverity::High),
            MinimumSeverity::High
        ));
        assert!(matches!(
            min_severity_from_arg(VulnerabilitySeverity::Critical),
            MinimumSeverity::Critical
        ));

        for (raw, expected) in [
            ("soc2", ComplianceFramework::Soc2),
            ("iso27001", ComplianceFramework::Iso27001),
            ("fedramp", ComplianceFramework::Fedramp),
            ("hipaa", ComplianceFramework::Hipaa),
            ("pci-dss", ComplianceFramework::PciDss),
        ] {
            assert_eq!(parse_compliance_framework(raw)?, expected);
        }
        assert!(parse_compliance_framework("unknown").is_err());

        for (verdict, label) in [
            (LocalPolicyVerdict::RejectMalware, "reject_malware"),
            (LocalPolicyVerdict::RejectExploited, "reject_exploited"),
            (LocalPolicyVerdict::WarnVulnerable, "warn_vulnerable"),
            (LocalPolicyVerdict::WarnPartial, "warn_partial"),
            (LocalPolicyVerdict::Allow, "allow"),
        ] {
            assert_eq!(verdict_label(verdict), label);
        }
        Ok(())
    }

    #[test]
    fn license_filter_and_summary_counts_cover_all_categories() {
        let gpl = vec!["gpl".to_string()];
        assert!(license_token_matches_filter("GPL-3.0-only", &gpl));
        assert!(license_token_matches_filter("GPL+", &gpl));
        assert!(!license_token_matches_filter("MIT", &gpl));
        assert!(license_token_matches_filter("MIT", &[]));

        let rows: Vec<LicenseRow> = [
            ("a", "MIT", LicenseCategory::Permissive, false),
            ("b", "GPL-3.0", LicenseCategory::Copyleft, false),
            ("c", "AGPL-3.0", LicenseCategory::StrongCopyleft, false),
            ("d", "Proprietary", LicenseCategory::Proprietary, true),
            ("e", "Custom", LicenseCategory::Unknown, true),
        ]
        .into_iter()
        .map(|(n, l, c, r)| (n.into(), l.into(), "1.0".into(), c, r))
        .collect();
        let counts = summarize_license_rows(&rows);
        assert_eq!(
            (
                counts.permissive,
                counts.copyleft,
                counts.strong_copyleft,
                counts.proprietary,
                counts.unknown,
                counts.unresolved_review
            ),
            (1, 1, 1, 1, 1, 2)
        );
        print_license_summary(&counts);
    }

    #[tokio::test]
    async fn slsa_validation_and_verified_paths() -> Result<()> {
        let ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };
        let identity = SlsaCertificateIdentity {
            identity: "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1"
                .into(),
            oidc_issuer: "https://token.actions.githubusercontent.com".into(),
        };
        assert!(
            check_slsa("Cargo.toml", &identity, Some("../bad.sigstore.json"), &ctx)
                .await
                .is_err()
        );
        assert!(
            check_slsa(
                "Cargo.toml",
                &identity,
                Some("missing-bundle-fixture.sigstore.json"),
                &ctx,
            )
            .await
            .is_err()
        );
        assert!(
            check_slsa("missing-slsa-target.bin", &identity, None, &ctx)
                .await
                .is_err()
        );
        let ok_slsa = crate::core::security::slsa::SlsaVerificationResult {
            verified: true,
            slsa_level: crate::core::security::SlsaLevel::Level3,
            transparency_log_entry: Some("rekor-uuid-2".into()),
            builder_id: Some("https://github.com/actions/runner".into()),
            build_timestamp: Some("2026-01-01T00:00:00Z".into()),
            error: None,
        };
        check_slsa_with("Cargo.toml", &identity, None, &ctx, |_, _, _, _| {
            std::future::ready(Ok(ok_slsa.clone()))
        })
        .await?;
        check_slsa_with("Cargo.toml", &identity, None, &json_ctx, |_, _, _, _| {
            std::future::ready(Ok(ok_slsa))
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn fix_vulnerabilities_with_supports_dry_run_apply_and_json_modes() -> Result<()> {
        use crate::core::security::scan::{
            AuditCoverage, FindingApplicability, MinimumSeverity, SecurityAuditResult,
            Vulnerability,
        };

        let human_ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };
        let mock_scan = SecurityAuditResult {
            total_vulnerabilities: 2,
            high_severity: 1,
            vulnerabilities: vec![
                (
                    "openssl".to_string(),
                    vec![Vulnerability {
                        id: "CVE-2026-0001".into(),
                        summary: "applicable".into(),
                        score: Some("8.5".into()),
                        advisory_severity: None,
                        native_advisory: None,
                        applicability: FindingApplicability::Applicable,
                        affected_installed: Vec::new(),
                    }],
                ),
                (
                    "curl".to_string(),
                    vec![Vulnerability {
                        id: "CVE-2026-0002".into(),
                        summary: "possible".into(),
                        score: Some("7.5".into()),
                        advisory_severity: None,
                        native_advisory: None,
                        applicability: FindingApplicability::Possible,
                        affected_installed: Vec::new(),
                    }],
                ),
            ],
            coverage: AuditCoverage::Reported {
                assessed: Vec::new(),
                unassessed: Vec::new(),
                sources: Vec::new(),
            },
        };

        let scan_mock = || std::future::ready(Ok(mock_scan.clone()));
        let always_update = |_: &str| Ok(true);
        let confirm_cancel = || Ok(false);
        let confirm_proceed = || Ok(true);
        let applied = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record_apply = |pkgs: Vec<String>| {
            *applied.lock().unwrap() = pkgs;
            std::future::ready(Ok(()))
        };

        let opts = |dry_run, yes| FixVulnerabilityOptions {
            dry_run,
            yes,
            min_severity: MinimumSeverity::Medium,
        };

        // --json without --dry-run or --yes must fail before prompting.
        let err = fix_vulnerabilities_with(
            opts(false, false),
            &json_ctx,
            &scan_mock,
            &always_update,
            &confirm_cancel,
            &record_apply,
        )
        .await
        .expect_err("json without --dry-run or --yes must be rejected");
        assert!(err.to_string().contains("--dry-run or --yes"));
        assert!(applied.lock().unwrap().is_empty());

        // Dry-run does not invoke apply_fn (both human and JSON).
        let res = fix_vulnerabilities_with(
            opts(true, false),
            &human_ctx,
            &scan_mock,
            &always_update,
            &confirm_cancel,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert!(applied.lock().unwrap().is_empty());

        let res = fix_vulnerabilities_with(
            opts(true, false),
            &json_ctx,
            &scan_mock,
            &always_update,
            &confirm_cancel,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert!(applied.lock().unwrap().is_empty());

        // Declining interactive confirmation cancels without invoking apply_fn.
        let res = fix_vulnerabilities_with(
            opts(false, false),
            &human_ctx,
            &scan_mock,
            &always_update,
            &confirm_cancel,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert!(applied.lock().unwrap().is_empty());

        // Non-dry-run with --yes invokes injected apply_fn in JSON mode.
        let res = fix_vulnerabilities_with(
            opts(false, true),
            &json_ctx,
            &scan_mock,
            &always_update,
            &confirm_proceed,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(*applied.lock().unwrap(), vec!["openssl".to_string()]);
        applied.lock().unwrap().clear();

        // Human mode with confirmation and both fixable + unfixable findings.
        let mut mixed_scan = mock_scan.clone();
        mixed_scan.total_vulnerabilities = 3;
        mixed_scan.vulnerabilities.push((
            "zlib".to_string(),
            vec![Vulnerability {
                id: "CVE-2026-0003".into(),
                summary: "unfixable".into(),
                score: Some("9.0".into()),
                advisory_severity: None,
                native_advisory: None,
                applicability: FindingApplicability::Applicable,
                affected_installed: Vec::new(),
            }],
        ));
        let res = fix_vulnerabilities_with(
            opts(false, false),
            &human_ctx,
            || std::future::ready(Ok(mixed_scan)),
            |pkg| Ok(pkg == "openssl"),
            &confirm_proceed,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(*applied.lock().unwrap(), vec!["openssl".to_string()]);
        applied.lock().unwrap().clear();

        // Unfixable findings (has_update == false) do not invoke apply_fn.
        let res = fix_vulnerabilities_with(
            opts(false, true),
            &json_ctx,
            &scan_mock,
            |_| Ok(false),
            &confirm_proceed,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert!(applied.lock().unwrap().is_empty());

        // Clean scan succeeds in JSON mode.
        let clean = SecurityAuditResult {
            total_vulnerabilities: 0,
            high_severity: 0,
            vulnerabilities: Vec::new(),
            coverage: AuditCoverage::Reported {
                assessed: Vec::new(),
                unassessed: Vec::new(),
                sources: Vec::new(),
            },
        };
        let res = fix_vulnerabilities_with(
            opts(false, true),
            &json_ctx,
            || std::future::ready(Ok(clean)),
            &always_update,
            &confirm_proceed,
            &record_apply,
        )
        .await;
        assert!(res.is_ok());
        assert!(applied.lock().unwrap().is_empty());

        // Typed entry point fails fast in JSON mode without --dry-run/--yes.
        assert!(
            fix_vulnerabilities_typed(false, false, MinimumSeverity::High, &json_ctx)
                .await
                .is_err()
        );

        if !console::user_attended() {
            assert!(confirm_security_upgrades().is_err());
        }
        Ok(())
    }

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn apply_native_security_updates_handles_empty_list_and_mock_backend() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_str = dir.path().to_str().expect("utf8 tempdir").to_owned();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let mock_err = temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            rt.block_on(apply_native_security_updates(Vec::new()))
        })
        .expect_err("mock backend must refuse native remediation");
        assert!(mock_err.to_string().contains("require an Arch host"));

        let _ = temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_DATA_DIR", Some(dir_str.as_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
            ],
            || rt.block_on(apply_native_security_updates(Vec::new())),
        );
        Ok(())
    }

    #[test]
    fn scan_licenses_and_compliance_report_cover_export_and_table_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let json_export = dir.path().join("licenses.json");
        let csv_export = dir.path().join("licenses.csv");
        let human_ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };

        let entry_res =
            scan_licenses_typed(LicenseOutputFormat::Table, None, None, false, &json_ctx);
        #[cfg(not(feature = "arch"))]
        assert!(entry_res.is_err());
        #[cfg(feature = "arch")]
        let _ = entry_res;

        let mut packages: Vec<(String, String, String)> = vec![
            ("unknown-pkg".into(), String::new(), "0.1".into()),
            ("gpl-pkg".into(), "GPL-3.0-only".into(), "2.0".into()),
        ];
        packages
            .extend((0..21).map(|i| (format!("pkg-{i}"), "MIT".to_string(), "1.0".to_string())));

        let policy = SecurityPolicy {
            allowed_licenses: vec!["MIT".to_string()],
            ..Default::default()
        };

        let json_err = scan_licenses_with(
            LicenseOutputFormat::Json,
            Some(json_export.to_string_lossy().into_owned()),
            None,
            true,
            &json_ctx,
            packages.clone(),
            Some(&policy),
        )
        .expect_err("policy violations must fail JSON export");
        assert!(json_err.to_string().contains("violation"));
        assert!(json_export.exists());

        let csv_err = scan_licenses_with(
            LicenseOutputFormat::Csv,
            Some(csv_export.to_string_lossy().into_owned()),
            None,
            true,
            &human_ctx,
            packages.clone(),
            Some(&policy),
        )
        .expect_err("policy violations must fail human export");
        assert!(csv_err.to_string().contains("violation"));
        assert!(csv_export.exists());

        let table_err = scan_licenses_with(
            LicenseOutputFormat::Table,
            None,
            None,
            true,
            &human_ctx,
            packages.clone(),
            Some(&policy),
        )
        .expect_err("policy violations must fail table output");
        assert!(table_err.to_string().contains("violation"));

        let stdout_res = scan_licenses_with(
            LicenseOutputFormat::Json,
            None,
            Some("mit".to_string()),
            false,
            &json_ctx,
            packages,
            None,
        );
        assert!(stdout_res.is_ok());

        let p = dir.path();
        report_compliance_export(&json_ctx, Some("2026-Q1"), p, p, p, p, p);
        report_compliance_export(&human_ctx, Some("2026-Q1"), p, p, p, p, p);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn json_and_colored_exports_for_sbom_audit_log_and_secrets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let sbom_out = dir.path().join("sbom.json");
        let audit_csv = dir.path().join("audit-export.csv");
        let audit_json = dir.path().join("audit-export.json");
        let empty_scan_dir = dir.path().join("empty-secrets");
        std::fs::create_dir(&empty_scan_dir)?;

        let mut logger = AuditLogger::new_in(dir.path().join("audit/audit.jsonl"))?;
        let event = crate::core::security::audit::AuditEventType::ConfigChanged;
        assert!(
            logger
                .log(event, AuditSeverity::Info, "=cmd()", "+formula")
                .is_ok()
        );

        let sbom_value = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
            "metadata": {
                "timestamp": "2026-01-01T00:00:00Z",
                "tools": [],
                "component": {
                    "type": "operating-system",
                    "name": "Arch Linux",
                    "version": "rolling"
                }
            },
            "components": []
        });
        let sbom: crate::core::security::Sbom = serde_json::from_value(sbom_value)?;
        let human_ctx = CliContext { json: false };
        let json_ctx = CliContext { json: true };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }

        let vars = [
            ("NO_COLOR", None::<&str>),
            ("OMG_COLORS", Some("always")),
            ("OMG_DATA_DIR", Some(dir.path().to_str().expect("utf8 dir"))),
            ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
        ];
        let run_result = temp_env::with_vars(vars, || -> Result<()> {
            assert!(show_policy(&human_ctx).is_ok());
            assert!(show_policy(&json_ctx).is_ok());

            let identity = SlsaCertificateIdentity {
                identity: "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1"
                    .into(),
                oidc_issuer: "https://token.actions.githubusercontent.com".into(),
            };
            let ok_slsa = crate::core::security::slsa::SlsaVerificationResult {
                verified: true,
                slsa_level: crate::core::security::SlsaLevel::Level3,
                transparency_log_entry: Some("rekor-uuid-color".into()),
                builder_id: Some("https://github.com/actions/runner".into()),
                build_timestamp: Some("2026-01-01T00:00:00Z".into()),
                error: None,
            };
            let slsa_res = rt.block_on(check_slsa_with(
                "Cargo.toml",
                &identity,
                None,
                &human_ctx,
                |_, _, _, _| std::future::ready(Ok(ok_slsa)),
            ));
            assert!(slsa_res.is_ok());

            let sbom_path_str = sbom_out.to_string_lossy().into_owned();
            assert!(
                export_sbom_report(
                    &SbomGenerator::new(),
                    sbom.clone(),
                    Some(sbom_path_str.clone()),
                    false,
                    false
                )
                .is_ok()
            );
            assert!(
                export_sbom_report(&SbomGenerator::new(), sbom, Some(sbom_path_str), true, true)
                    .is_ok()
            );

            let csv_str = audit_csv.to_string_lossy().into_owned();
            assert!(view_audit_log_typed(Some(5), None, Some(csv_str), &json_ctx).is_ok());
            let csv_text = std::fs::read_to_string(&audit_csv)?;
            assert!(csv_text.contains("'+formula"));
            assert!(csv_text.contains("'=cmd()"));

            let json_str = audit_json.to_string_lossy().into_owned();
            assert!(view_audit_log_typed(Some(5), None, Some(json_str), &human_ctx).is_ok());
            assert!(view_audit_log_typed(Some(5), None, None, &json_ctx).is_ok());
            assert!(view_audit_log_typed(Some(1), None, None, &human_ctx).is_ok());
            assert!(format_audit_log_summary(1, 5).contains("Showing 1 of 5 entries"));

            let vanished_dir = dir.path().join("vanished-audit");
            let vanished_logger = AuditLogger::new_in(vanished_dir.join("audit.jsonl"))?;
            std::fs::remove_dir_all(&vanished_dir)?;
            let (vanished_entries, vanished_total) =
                read_audit_entries(&vanished_logger, 10, None)?;
            assert!(vanished_entries.is_empty() && vanished_total == 0);

            let empty_str = empty_scan_dir.to_string_lossy().into_owned();
            assert!(scan_secrets(Some(empty_str.clone()), &human_ctx).is_ok());
            assert!(scan_secrets(Some(empty_str), &json_ctx).is_ok());
            Ok(())
        });
        assert!(run_result.is_ok());
        Ok(())
    }
}
