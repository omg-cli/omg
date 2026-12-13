//! Runtime advisory authority is bound to source evidence, installed bytes and the caller.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::common::RuntimeLockMode;
use crate::core::security::advisory_review::AdvisoryRiskReview;
use crate::core::security::policy::SecurityPolicy;
use crate::core::security::scan::{
    AdvisoryProvenance, AdvisoryReference, AdvisorySeverity, FindingApplicability,
    InstalledIdentity, NativeAdvisory, Vulnerability,
};
use crate::core::security::vulnerability::{PackageAssessment, PackageCoverage, UnknownCoverage};
use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

const ENDPOINT: &str = "https://omg-advisories.latham.workers.dev/v1/runtimes/";
const MAX_REPORT: usize = 2 * 1024 * 1024;
const MAX_TREE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 200_000;
const MAX_AGE_SECONDS: i64 = 30 * 60;
const OWNED_MARKERS: &[&str] = &[".omg-install-complete", ".omg-installing"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReviewMode {
    FreshAttended,
    CachedOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeQuery {
    pub(crate) runtime: String,
    pub(crate) vendor: String,
    pub(crate) version: String,
    pub(crate) os: String,
    pub(crate) arch: String,
}

pub(crate) trait RuntimeEvidenceSource: Send + Sync {
    fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>>;
}

#[derive(Clone)]
pub(crate) struct RuntimeSecurity {
    source: Arc<dyn RuntimeEvidenceSource>,
}

impl Default for RuntimeSecurity {
    fn default() -> Self {
        Self::with_source(Arc::new(HttpSource))
    }
}

struct HttpSource;
impl RuntimeEvidenceSource for HttpSource {
    fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
        let mut url = reqwest::Url::parse(&format!("{ENDPOINT}{}", query.runtime))?;
        url.query_pairs_mut()
            .append_pair("version", &query.version)
            .append_pair("vendor", &query.vendor)
            .append_pair("os", &query.os)
            .append_pair("arch", &query.arch);
        super::tool_artifacts::scoped_future(async move {
            let response = crate::core::http::fetch_public_download_fresh(
                url.as_str(),
                "omg-runtime-advisories/1",
                Some(std::time::Duration::from_secs(20)),
            )
            .await?;
            runtime_response_bytes(response).await
        })
        .context("Runtime advisory transport failed")
    }
}

async fn runtime_response_bytes(mut response: reqwest::Response) -> Result<Vec<u8>> {
    ensure!(
        response.status().is_success(),
        "Runtime advisory provider returned HTTP {}",
        response.status()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_REPORT,
            "Runtime advisory response exceeds its bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReceipt {
    name: String,
    url: String,
    revision: Option<String>,
    payload_sha256: String,
    checked_at: jiff::Timestamp,
    complete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    id: String,
    summary: String,
    applicability: FindingApplicability,
    severity: Option<String>,
    urls: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Coverage {
    Assessed,
    Partial,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version: u32,
    identity: RuntimeQuery,
    checked_at: jiff::Timestamp,
    coverage: Coverage,
    findings: Vec<Finding>,
    gaps: Vec<String>,
    sources: Vec<SourceReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallIdentity {
    schema_version: u32,
    runtime: String,
    requested: String,
    version: String,
    vendor: String,
    build: String,
    source_url: String,
    artifact_sha256: String,
    components: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheRecord {
    schema_version: u32,
    destination: PathBuf,
    query: RuntimeQuery,
    content_sha256: String,
    identity_sha256: String,
    policy_sha256: String,
    #[serde(default)]
    local_gaps: Vec<String>,
    uid: u32,
    euid: u32,
    report: Envelope,
    accepted_review: Option<String>,
}

#[derive(Debug)]
pub(crate) struct RuntimeAdmission {
    record: CacheRecord,
    tree: PathBuf,
    _lease: Option<super::common::RuntimeLease>,
}

impl RuntimeAdmission {
    pub(crate) fn identity_context(&self) -> Result<String> {
        self.verify_before_execution()?;
        Ok(serde_json::to_string(&(
            &self.record.query,
            &self.record.destination,
            &self.record.content_sha256,
            &self.record.identity_sha256,
            &self.record.policy_sha256,
            self.record.uid,
            self.record.euid,
        ))?)
    }
    pub(crate) fn verify_before_execution(&self) -> Result<()> {
        self.verify_tree(&self.tree)
    }

    pub(crate) fn before_execution(&self, tree: &Path) -> Result<()> {
        self.verify_tree(tree)
    }
    pub(crate) fn verify(&self, version_dir: &Path) -> Result<()> {
        let root = canonical_destination(version_dir)?;
        ensure!(
            root == self.record.destination,
            "Runtime advisory admission names another destination"
        );
        self.verify_tree(version_dir)
    }

    fn verify_tree(&self, tree: &Path) -> Result<()> {
        self.verify_content(tree)?;
        let policy_sha256 = policy_digest()?;
        self.verify_policy_and_envelope(tree, &policy_sha256)
    }

    fn verify_content(&self, tree: &Path) -> Result<()> {
        let canonical = canonical_destination(tree)?;
        let content = tree_digest(tree)?;
        let identity = read_identity(&self.record.destination)?;
        let identity_sha256 = identity_digest(identity.as_ref())?;
        self.verify_content_digests(&canonical, &content, &identity_sha256, principal())
    }

    fn verify_content_digests(
        &self,
        canonical: &Path,
        content_sha256: &str,
        identity_sha256: &str,
        principal_ids: (u32, u32),
    ) -> Result<()> {
        ensure!(
            canonical == self.tree || canonical == self.record.destination,
            "Runtime advisory execution names another tree"
        );
        ensure!(
            principal_ids == (self.record.uid, self.record.euid),
            "Runtime advisory principal changed"
        );
        ensure!(
            content_sha256 == self.record.content_sha256,
            "Runtime content changed after advisory review"
        );
        ensure!(
            identity_sha256 == self.record.identity_sha256,
            "Runtime identity or publisher changed after advisory review"
        );
        Ok(())
    }

    fn verify_policy_and_envelope(&self, tree: &Path, policy_sha256: &str) -> Result<()> {
        ensure!(
            policy_sha256 == self.record.policy_sha256,
            "Runtime advisory policy changed"
        );
        validate_envelope(
            &self.record.report,
            &self.record.query,
            jiff::Timestamp::now(),
        )?;
        validate_acceptance(&self.record)?;
        if self.record.query.runtime == "pi" {
            verify_pi_dependency(tree)?;
        }
        Ok(())
    }

    fn verify_with_digests(
        &self,
        tree: &Path,
        canonical: &Path,
        content_sha256: &str,
        identity_sha256: &str,
        policy_sha256: &str,
        principal_ids: (u32, u32),
    ) -> Result<()> {
        self.verify_content_digests(canonical, content_sha256, identity_sha256, principal_ids)?;
        self.verify_policy_and_envelope(tree, policy_sha256)
    }
}

pub(crate) fn admit_installed(
    runtime: &str,
    version_dir: &Path,
    mode: ReviewMode,
) -> Result<RuntimeAdmission> {
    admit_installed_with_source(runtime, version_dir, mode, &HttpSource)
}

pub(crate) fn admit_installed_with_source(
    runtime: &str,
    version_dir: &Path,
    mode: ReviewMode,
    source: &dyn RuntimeEvidenceSource,
) -> Result<RuntimeAdmission> {
    ensure!(
        super::common::is_valid_version_dir(version_dir),
        "Runtime is not fully installed"
    );
    // Cached validation never publishes a new identity or review. Multiple
    // readers can hash the same installation while still excluding writers.
    let access = match mode {
        ReviewMode::CachedOnly => RuntimeLockMode::Use,
        ReviewMode::FreshAttended => RuntimeLockMode::Mutation,
    };
    let _admission_lease = lock_admission(version_dir, access)?;
    let version = version_dir
        .file_name()
        .and_then(|name| name.to_str())
        .context("Runtime advisory version has no valid name")?;
    admit_tree(
        runtime,
        version,
        version_dir,
        version_dir,
        mode,
        source,
        None,
    )
}

impl RuntimeSecurity {
    pub(crate) fn with_source(source: Arc<dyn RuntimeEvidenceSource>) -> Self {
        Self { source }
    }

    pub(crate) fn installed(
        &self,
        runtime: &str,
        version_dir: &Path,
        mode: ReviewMode,
    ) -> Result<RuntimeAdmission> {
        admit_installed_with_source(runtime, version_dir, mode, self.source.as_ref())
    }

    pub(crate) fn prepare_staged(
        &self,
        runtime: &str,
        version: &str,
        staging: &Path,
        destination: &Path,
    ) -> Result<RuntimeAdmission> {
        admit_tree(
            runtime,
            version,
            staging,
            destination,
            ReviewMode::FreshAttended,
            self.source.as_ref(),
            Some(&[]),
        )
    }

    pub(crate) fn prepare_incremental(
        &self,
        base: &RuntimeAdmission,
        requested: &str,
        staging: &Path,
    ) -> Result<RuntimeAdmission> {
        admit_tree(
            &base.record.query.runtime,
            requested,
            staging,
            &base.record.destination,
            ReviewMode::FreshAttended,
            self.source.as_ref(),
            Some(&base.record.local_gaps),
        )
    }

    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self::with_source(Arc::new(FixtureSource))
    }
}

/// Common mutation helpers can consume only a validated, already reviewed installation.
pub(crate) fn require_prepared(tree: &Path, destination: &Path) -> Result<RuntimeAdmission> {
    let admission = recorded_admission(tree, destination)?;
    admission.verify_tree(tree)?;
    Ok(admission)
}

/// Updates verify the copied base against the old receipt and review the
/// completed candidate under current policy with fresh advisory evidence.
pub(crate) fn require_incremental_base(
    tree: &Path,
    destination: &Path,
) -> Result<RuntimeAdmission> {
    let admission = recorded_admission(tree, destination)?;
    admission.verify_content(tree)?;
    validate_acceptance(&admission.record)?;
    Ok(admission)
}

fn recorded_admission(tree: &Path, destination: &Path) -> Result<RuntimeAdmission> {
    let destination = canonical_destination(destination)?;
    let record = load_cache(&destination)?.context(
        "Runtime advisory review is missing; run explicit omg use to review this version",
    )?;
    Ok(RuntimeAdmission {
        record,
        tree: canonical_destination(tree)?,
        _lease: None,
    })
}

/// Automatic hooks may validate current evidence, but cannot fetch or prompt.
pub(crate) fn require_selected_path(runtime: &str, binary_dir: &Path) -> Result<RuntimeAdmission> {
    admit_selected_path(runtime, binary_dir, ReviewMode::CachedOnly)
}

pub(crate) fn admit_selected_path(
    runtime: &str,
    binary_dir: &Path,
    mode: ReviewMode,
) -> Result<RuntimeAdmission> {
    let root = match runtime {
        "bun" | "dotnet" => binary_dir.to_path_buf(),
        "swift" => binary_dir
            .parent()
            .and_then(Path::parent)
            .context("Swift runtime advisory root is missing")?
            .to_path_buf(),
        _ => binary_dir
            .parent()
            .context("Runtime advisory root is missing")?
            .to_path_buf(),
    };
    let versions = root
        .parent()
        .context("Runtime advisory root has no versions parent")?;
    ensure!(
        versions.file_name().and_then(|name| name.to_str()) == Some(runtime)
            && versions
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                == Some("versions"),
        "System or unversioned runtime has no managed advisory identity; install and select it with omg use {runtime} <version>"
    );
    let lease = super::common::try_lock_runtime_use(versions)?;
    let admission = admit_installed(runtime, &root, mode)?;
    ensure!(
        admission.record.query.runtime == runtime,
        "Runtime advisory path belongs to another product"
    );
    Ok(RuntimeAdmission {
        _lease: Some(lease),
        ..admission
    })
}

fn admit_tree(
    runtime: &str,
    requested: &str,
    tree: &Path,
    destination: &Path,
    mode: ReviewMode,
    source: &dyn RuntimeEvidenceSource,
    candidate_gaps: Option<&[String]>,
) -> Result<RuntimeAdmission> {
    let candidate = candidate_gaps.is_some();
    let destination = canonical_destination(destination)?;
    let prior = load_cache(&destination)?;
    if mode == ReviewMode::CachedOnly {
        ensure!(
            prior.is_some(),
            "Runtime advisory evidence is missing; run explicit omg use to review this version"
        );
    }
    let identity = read_identity(&destination)?;
    let (query, identity_gap) = resolve_identity(runtime, requested, tree, identity.as_ref())?;
    let content = tree_digest(tree)?;
    let identity_sha256 = identity_digest(identity.as_ref())?;
    let policy = SecurityPolicy::load_current()?;
    let policy_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&policy)?));
    let (uid, euid) = principal();
    if mode == ReviewMode::CachedOnly || !candidate {
        let cached = prior
            .as_ref()
            .map(|record| -> Result<RuntimeAdmission> {
                ensure!(
                    record.query == query
                        && record.content_sha256 == content
                        && record.policy_sha256 == policy_sha256,
                    "Runtime advisory evidence changed; run explicit omg use for a new review"
                );
                let canonical_tree = canonical_destination(tree)?;
                ensure!(
                    canonical_tree == record.destination,
                    "Runtime advisory admission names another destination"
                );
                let admission = RuntimeAdmission {
                    record: record.clone(),
                    tree: canonical_tree.clone(),
                    _lease: None,
                };
                admission.verify_with_digests(
                    tree,
                    &canonical_tree,
                    &content,
                    &identity_sha256,
                    &policy_sha256,
                    (uid, euid),
                )?;
                Ok(admission)
            })
            .transpose();
        match cached {
            Ok(Some(admission)) => return Ok(admission),
            Err(error) if mode == ReviewMode::CachedOnly => return Err(error),
            Ok(None) if mode == ReviewMode::CachedOnly => anyhow::bail!(
                "Runtime advisory evidence is missing; run explicit omg use to review this version"
            ),
            Ok(None) | Err(_) => {}
        }
    }
    let mut local_gaps = candidate_gaps
        .or_else(|| prior.as_ref().map(|record| record.local_gaps.as_slice()))
        .unwrap_or_default()
        .to_vec();
    local_gaps.extend(identity_gap);
    if !candidate
        && prior
            .as_ref()
            .is_some_and(|record| record.content_sha256 != content)
    {
        local_gaps.push("Installed runtime content differs from the previous verified content; its declared version no longer establishes unchanged publisher identity".to_owned());
    }
    if !candidate
        && prior
            .as_ref()
            .is_some_and(|record| record.identity_sha256 != identity_sha256)
    {
        local_gaps.push("Installed publisher identity differs from the previous verified identity; new archive metadata does not authenticate unchanged installed bytes".to_owned());
    }
    local_gaps.sort();
    local_gaps.dedup();
    let mut report = read_report(source, &query, prior.as_ref().map(|record| &record.report));
    if !local_gaps.is_empty() {
        report.coverage = Coverage::Unknown;
        report.gaps.extend(local_gaps.iter().cloned());
    }
    validate_envelope(&report, &query, jiff::Timestamp::now())?;
    let mut record = CacheRecord {
        schema_version: 1,
        destination,
        query,
        content_sha256: content,
        identity_sha256,
        policy_sha256,
        local_gaps: local_gaps.clone(),
        uid,
        euid,
        report,
        accepted_review: None,
    };
    let evaluated = assessments(&record.report)?;
    for assessment in &evaluated {
        policy.check_source(&assessment.package.name, &assessment.package.origin, None)?;
    }
    let context = context(&record)?;
    let mut pending = AdvisoryRiskReview::new_with_unknown(&evaluated, &context)?;
    for attempt in 0..3 {
        let Some(review) = pending.take() else { break };
        let reusable = attempt == 0
            && prior.as_ref().is_some_and(|previous| {
                previous.accepted_review.as_deref() == Some(review.id())
                    && validate_acceptance(previous).is_ok()
            });
        if !reusable {
            let mut details = review.details().to_owned();
            if attempt > 0 {
                details.push_str("\nRuntime advisory evidence changed since the previous review.");
            }
            for gap in &record.report.gaps {
                let _ = write!(details, "\nCoverage gap: {}", serde_json::to_string(gap)?);
            }
            for source in &record.report.sources {
                let _ = write!(
                    details,
                    "\nSource: {}\n{}",
                    serde_json::to_string(&source.name)?,
                    source.url
                );
            }
            ensure!(
                details.len() <= 60 * 1024,
                "Runtime advisory review exceeds the terminal display bound"
            );
            crate::core::privilege::confirm_security_review(
                &details,
                review.id(),
                review.kind(),
                uid,
                &|| Ok(()),
            )?;
        }
        let mut current = read_report(source, &record.query, Some(&record.report));
        if !local_gaps.is_empty() {
            current.coverage = Coverage::Unknown;
            current.gaps.extend(local_gaps.iter().cloned());
        }
        pending = AdvisoryRiskReview::new_with_unknown(&assessments(&current)?, &context)?;
        let acceptance = review.accept(&format!("accept {}", review.id()))?;
        record.report = current;
        if pending
            .as_ref()
            .is_some_and(|current| acceptance.matches(current))
        {
            record.accepted_review = Some(review.id().to_owned());
            break;
        }
    }
    ensure!(
        pending.is_none() || record.accepted_review.is_some(),
        "Runtime advisory evidence kept changing during review; try again"
    );
    let admission = RuntimeAdmission {
        record,
        tree: canonical_destination(tree)?,
        _lease: None,
    };
    admission.verify_tree(tree)?;
    save_cache(&admission.record)?;
    Ok(admission)
}

fn context(record: &CacheRecord) -> Result<String> {
    Ok(serde_json::to_string(&(
        "omg-runtime-admission-v1",
        &record.destination,
        &record.query,
        &record.content_sha256,
        &record.identity_sha256,
        &record.policy_sha256,
        record.uid,
        record.euid,
    ))?)
}

fn validate_acceptance(record: &CacheRecord) -> Result<()> {
    ensure!(
        record.schema_version == 1,
        "Unsupported runtime advisory cache schema"
    );
    ensure!(
        record.local_gaps.is_empty()
            || (record.report.coverage == Coverage::Unknown
                && record
                    .local_gaps
                    .iter()
                    .all(|gap| record.report.gaps.contains(gap))),
        "Unresolved local runtime integrity cannot become assessed coverage"
    );
    let review =
        AdvisoryRiskReview::new_with_unknown(&assessments(&record.report)?, &context(record)?)?;
    ensure!(
        match review {
            Some(review) => record.accepted_review.as_deref() == Some(review.id()),
            None => record.accepted_review.is_none(),
        },
        "Runtime advisory decision does not match current evidence"
    );
    Ok(())
}

fn read_report(
    source: &dyn RuntimeEvidenceSource,
    query: &RuntimeQuery,
    previous: Option<&Envelope>,
) -> Envelope {
    let result = source.read(query).and_then(|raw| {
        ensure!(
            raw.len() <= MAX_REPORT,
            "Runtime advisory response exceeds its bound"
        );
        let report: Envelope =
            serde_json::from_slice(&raw).context("Malformed runtime advisory response")?;
        validate_envelope(&report, query, jiff::Timestamp::now())?;
        Ok(report)
    });
    match result {
        Ok(report) => report,
        Err(error) => Envelope {
            schema_version: 1,
            identity: query.clone(),
            checked_at: jiff::Timestamp::now(),
            coverage: Coverage::Unknown,
            findings: previous
                .map(|report| report.findings.clone())
                .unwrap_or_default(),
            gaps: vec![format!(
                "Runtime advisory provider is unavailable: {}",
                crate::cli::style::sanitize_terminal_text(&format!("{error:#}"))
                    .chars()
                    .take(500)
                    .collect::<String>()
            )],
            sources: Vec::new(),
        },
    }
}

fn validate_envelope(report: &Envelope, query: &RuntimeQuery, now: jiff::Timestamp) -> Result<()> {
    ensure!(
        report.schema_version == 1 && report.identity == *query,
        "Runtime advisory identity or schema mismatch"
    );
    fresh(report.checked_at, now)?;
    ensure!(
        report.findings.len() <= 512 && report.gaps.len() <= 64 && report.sources.len() <= 16,
        "Runtime advisory inventory exceeds its bound"
    );
    ensure!(
        report.coverage != Coverage::Assessed
            || (!report.sources.is_empty()
                && report.sources.iter().all(|source| source.complete)
                && report.gaps.is_empty()),
        "Incomplete runtime advisory source cannot establish assessed coverage"
    );
    ensure!(
        !report.sources.is_empty()
            || (report.coverage == Coverage::Unknown && !report.gaps.is_empty()),
        "Empty runtime sources require explicit Unknown coverage"
    );
    ensure!(
        report.coverage != Coverage::Unknown || !report.gaps.is_empty(),
        "Unknown runtime advisory coverage lacks a reason"
    );
    let mut ids = BTreeSet::new();
    for finding in &report.findings {
        text(&finding.id, 160)?;
        text(&finding.summary, 256)?;
        ensure!(
            ids.insert(&finding.id),
            "Duplicate runtime advisory identity"
        );
        ensure!(
            finding.urls.len() <= 4,
            "Runtime advisory references exceed their bound"
        );
        for url in &finding.urls {
            source_url(url)?;
        }
        if let Some(severity) = &finding.severity {
            text(severity, 64)?;
        }
    }
    for gap in &report.gaps {
        text(gap, 1024)?;
    }
    for source in &report.sources {
        text(&source.name, 128)?;
        source_url(&source.url)?;
        if let Some(revision) = &source.revision {
            text(revision, 256)?;
        }
        digest(&source.payload_sha256)?;
        fresh(source.checked_at, now)?;
        ensure!(
            report.checked_at <= source.checked_at,
            "Runtime advisory aggregate timestamp exceeds its source timestamp"
        );
    }
    Ok(())
}

fn assessments(report: &Envelope) -> Result<Vec<PackageAssessment>> {
    let mut findings = report.findings.clone();
    for finding in &mut findings {
        finding.urls.sort();
    }
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    let mut gaps = report.gaps.clone();
    gaps.sort();
    gaps.dedup();
    let mut sources = report
        .sources
        .iter()
        .map(|source| {
            (
                &source.name,
                &source.url,
                &source.revision,
                &source.payload_sha256,
                source.complete,
            )
        })
        .collect::<Vec<_>>();
    sources.sort();
    let semantic = serde_json::to_vec(&(report.coverage, findings, gaps, sources))?;
    let provenance = AdvisoryProvenance::RuntimeSnapshot {
        runtime: report.identity.runtime.clone(),
        source: ENDPOINT.to_owned(),
        payload_sha256: hex::encode(Sha256::digest(semantic)),
        checked_at: report.checked_at,
    };
    let package = SecurityPackage {
        origin: SecurityOrigin::RuntimeVendor {
            runtime: report.identity.runtime.clone(),
            vendor: report.identity.vendor.clone(),
        },
        name: report.identity.runtime.clone(),
        version: report.identity.version.clone(),
        advisory_source: None,
        architecture: Some(report.identity.arch.clone()),
        description: String::new(),
        licenses: Vec::new(),
    };
    let finding_identity = InstalledIdentity::from(&package);
    let findings = report
        .findings
        .iter()
        .map(|finding| Vulnerability {
            applicability: finding.applicability,
            id: finding.id.clone(),
            summary: finding.summary.clone(),
            score: None,
            advisory_severity: finding.severity.as_deref().and_then(|value| {
                match value.to_ascii_lowercase().as_str() {
                    "critical" => Some(AdvisorySeverity::Critical),
                    "high" | "important" => Some(AdvisorySeverity::Important),
                    "medium" | "moderate" => Some(AdvisorySeverity::Moderate),
                    "low" => Some(AdvisorySeverity::Low),
                    _ => None,
                }
            }),
            native_advisory: Some(NativeAdvisory {
                source: "runtime-vendor".to_owned(),
                advisory_nevra: report.identity.version.clone(),
                published_severity: finding
                    .severity
                    .clone()
                    .unwrap_or_else(|| "unspecified".to_owned()),
                description: report.gaps.join("; "),
                references: finding
                    .urls
                    .iter()
                    .map(|url| AdvisoryReference {
                        id: finding.id.clone(),
                        kind: "vendor".to_owned(),
                        url: url.clone(),
                    })
                    .collect(),
            }),
            affected_installed: vec![finding_identity.clone()],
        })
        .collect();
    Ok(vec![PackageAssessment {
        package,
        coverage: if report.coverage == Coverage::Assessed {
            PackageCoverage::Assessed { provenance }
        } else {
            PackageCoverage::Unknown {
                reason: UnknownCoverage::EvidenceUnavailable,
                provenance: Some(provenance),
            }
        },
        findings,
    }])
}

fn fresh(checked: jiff::Timestamp, now: jiff::Timestamp) -> Result<()> {
    let valid = checked <= now && now.as_second() - checked.as_second() <= MAX_AGE_SECONDS;
    if !valid {
        tracing::warn!(%checked, %now, maximum_age_seconds = MAX_AGE_SECONDS,
            "Runtime advisory evidence is stale or future-dated");
    }
    ensure!(valid, "Runtime advisory evidence is stale or future-dated");
    Ok(())
}
fn text(value: &str, limit: usize) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control),
        "Invalid bounded runtime advisory text"
    );
    Ok(())
}
fn digest(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "Invalid runtime advisory digest"
    );
    Ok(())
}
fn source_url(value: &str) -> Result<()> {
    text(value, 1024)?;
    let url = reqwest::Url::parse(value)?;
    ensure!(
        url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
        "Runtime advisory source must use HTTPS without credentials"
    );
    crate::core::http::validate_download_url(value)?;
    Ok(())
}
fn principal() -> (u32, u32) {
    (
        nix::unistd::getuid().as_raw(),
        nix::unistd::geteuid().as_raw(),
    )
}
fn policy_digest() -> Result<String> {
    loaded_policy_digest(SecurityPolicy::load_current())
}

fn loaded_policy_digest(policy: Result<SecurityPolicy>) -> Result<String> {
    let policy = policy?;
    let bytes = serde_json::to_vec(&policy)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn vendor(runtime: &str) -> &'static str {
    match runtime {
        "node" => "nodejs",
        "python" => "cpython",
        "go" => "golang",
        "rust" => "rust-lang",
        "ruby" => "ruby-lang",
        "java" => "temurin",
        "bun" => "oven-sh",
        "pi" => "earendil-works",
        "deno" => "denoland",
        "zig" => "ziglang",
        "dotnet" => "microsoft",
        "erlang" => "erlang",
        "php" => "php",
        "swift" => "swiftlang",
        _ => "unmapped",
    }
}

fn resolve_identity(
    runtime: &str,
    requested: &str,
    tree: &Path,
    identity: Option<&InstallIdentity>,
) -> Result<(RuntimeQuery, Option<String>)> {
    let vendor = vendor(runtime);
    crate::core::security::validate_runtime_version(requested)?;
    let mut version = requested.trim_start_matches('v').to_owned();
    let mut gap = (vendor == "unmapped")
        .then(|| format!("No supported runtime advisory product mapping exists for {runtime}"));
    if let Some(identity) = identity {
        ensure!(
            identity.schema_version == 1
                && identity.runtime == runtime
                && identity.vendor == vendor
                && identity.requested == requested,
            "Runtime publisher identity does not match installation"
        );
        version.clone_from(&identity.version);
    } else if runtime == "rust" {
        let bytes = read_regular(&tree.join(".omg-toolchain.toml"), 1024 * 1024)?;
        if let Some(bytes) = bytes {
            let metadata: toml::Value = toml::from_str(std::str::from_utf8(&bytes)?)?;
            if let Some(release) = metadata.get("release").and_then(toml::Value::as_str) {
                release
                    .split_whitespace()
                    .next()
                    .unwrap_or(release)
                    .clone_into(&mut version);
            }
        }
    }
    if runtime == "java"
        && version.split('.').count() < 3
        && let Some(bytes) = read_regular(&tree.join("release"), 1024 * 1024)?
    {
        let release = std::str::from_utf8(&bytes)?;
        if let Some(value) = release
            .lines()
            .find_map(|line| line.strip_prefix("JAVA_VERSION=\""))
            && let Some(value) = value.strip_suffix('"')
        {
            value.clone_into(&mut version);
        }
    }
    if runtime == "php" && version.split('.').count() < 3 {
        for header in [
            "include/php/main/php_version.h",
            "include/php8/main/php_version.h",
            "include/php/main/php.h",
        ] {
            if let Some(raw) = read_regular(&tree.join(header), 1024 * 1024)?
                && let Some(value) = std::str::from_utf8(&raw)?
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("#define PHP_VERSION "))
                    .map(str::trim)
                    .and_then(|value| value.strip_prefix('"'))
                    .and_then(|value| value.strip_suffix('"'))
            {
                value.clone_into(&mut version);
                break;
            }
        }
    }
    if identity.is_none() && runtime != "pi" {
        gap = Some(format!(
            "Publisher artifact identity is unavailable for existing {runtime} {requested}; advisory version metadata does not authenticate the installed content"
        ));
    }
    if !version.split('+').next().is_some_and(|value| {
        value.split('.').count()
            >= if matches!(runtime, "erlang" | "swift") {
                2
            } else {
                3
            }
            && value
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }) {
        gap = Some(format!(
            "Exact runtime identity for {runtime} {requested} could not be established without executing it"
        ));
    }
    let (mut os, mut arch) = (
        std::env::consts::OS.to_owned(),
        std::env::consts::ARCH.to_owned(),
    );
    if runtime == "rust" {
        let host = super::rust::RustToolchainSpec::parse(requested)?.host;
        let platform = match host.as_str() {
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => Some(("linux", "x86_64")),
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => {
                Some(("linux", "aarch64"))
            }
            "x86_64-apple-darwin" => Some(("macos", "x86_64")),
            "aarch64-apple-darwin" => Some(("macos", "aarch64")),
            _ => None,
        };
        if let Some((artifact_os, artifact_arch)) = platform {
            artifact_os.clone_into(&mut os);
            artifact_arch.clone_into(&mut arch);
        } else {
            "unknown".clone_into(&mut os);
            "unknown".clone_into(&mut arch);
            gap = Some(format!(
                "Rust compiler host {host} has no supported advisory platform mapping"
            ));
        }
    }
    text(&version, 128)?;
    Ok((
        RuntimeQuery {
            runtime: runtime.to_owned(),
            vendor: vendor.to_owned(),
            version,
            os,
            arch,
        },
        gap,
    ))
}

fn identity_digest(identity: Option<&InstallIdentity>) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&identity)?)))
}

fn canonical_destination(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "Runtime advisory destination must be absolute"
    );
    let parent = path
        .parent()
        .context("Runtime advisory destination has no parent")?
        .canonicalize()?;
    let name = path
        .file_name()
        .context("Runtime advisory destination has no filename")?;
    let result = parent.join(name);
    if let Ok(metadata) = fs::symlink_metadata(&result) {
        ensure!(
            metadata.is_dir() && !metadata.is_symlink(),
            "Runtime advisory destination is not a real directory. {}",
            super::common::blocked_install_destination(&result)
        );
    }
    Ok(result)
}

fn state_path(destination: &Path, suffix: &str) -> Result<PathBuf> {
    let parent = destination
        .parent()
        .context("Runtime advisory destination has no parent")?;
    let directory = parent.join(".security");
    if let Ok(metadata) = fs::symlink_metadata(&directory) {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            metadata.is_dir()
                && !metadata.is_symlink()
                && metadata.uid() == nix::unistd::geteuid().as_raw()
                && metadata.mode().trailing_zeros() >= 6,
            "Unsafe runtime advisory state directory"
        );
    }
    let key = hex::encode(Sha256::digest(serde_json::to_vec(&destination)?));
    Ok(directory.join(format!("{key}.{suffix}.json")))
}

fn read_regular(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path);
    let mut file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Read runtime advisory metadata"),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() <= limit as u64
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.permissions().mode() & 0o022 == 0,
        "Unsafe runtime advisory metadata"
    );
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "Runtime advisory metadata exceeds its bound"
    );
    Ok(Some(bytes))
}

fn load_cache(destination: &Path) -> Result<Option<CacheRecord>> {
    let Some(bytes) = read_regular(&state_path(destination, "admission")?, MAX_REPORT * 2)? else {
        return Ok(None);
    };
    let record: CacheRecord =
        serde_json::from_slice(&bytes).context("Invalid runtime advisory cache")?;
    ensure!(
        record.destination == destination,
        "Runtime advisory cache names another installation"
    );
    Ok(Some(record))
}
fn read_identity(destination: &Path) -> Result<Option<InstallIdentity>> {
    read_regular(&state_path(destination, "identity")?, 1024 * 1024)?
        .map(|bytes| serde_json::from_slice(&bytes).context("Invalid runtime publisher identity"))
        .transpose()
}
fn write_state(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let parent = path
        .parent()
        .context("Runtime advisory state has no parent")?;
    crate::core::paths::create_private_data_directory(parent)?;
    let metadata = fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir()
            && !metadata.is_symlink()
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.permissions().mode().trailing_zeros() >= 6,
        "Unsafe runtime advisory state ownership"
    );
    crate::core::safe_ops::atomic_write_file_sync_private(path, bytes)
}
fn save_cache(record: &CacheRecord) -> Result<()> {
    write_state(
        &state_path(&record.destination, "admission")?,
        &serde_json::to_vec(record)?,
    )
}

fn lock_admission(
    destination: &Path,
    access: RuntimeLockMode,
) -> Result<super::common::RuntimeLease> {
    let destination = canonical_destination(destination)?;
    let version = destination
        .file_name()
        .and_then(|value| value.to_str())
        .context("Runtime admission version is missing")?;
    crate::core::security::validate_runtime_version(version)?;
    super::common::lock_runtime_file(
        destination
            .parent()
            .context("Runtime admission parent is missing")?,
        &format!(".admission-{version}.lock"),
        access,
    )
}

/// Preserve the published authority until its candidate is actually published.
#[must_use]
pub(crate) struct PublisherTransaction {
    state: Vec<(PathBuf, Option<Vec<u8>>)>,
    _lease: super::common::RuntimeLease,
    committed: bool,
}

impl PublisherTransaction {
    fn begin(destination: &Path) -> Result<Self> {
        let lease = lock_admission(destination, RuntimeLockMode::Mutation)?;
        let mut state = Vec::new();
        for (suffix, limit) in [("identity", MAX_REPORT), ("admission", MAX_REPORT * 2)] {
            let path = state_path(destination, suffix)?;
            state.push((path.clone(), read_regular(&path, limit)?));
        }
        Ok(Self {
            state,
            _lease: lease,
            committed: false,
        })
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PublisherTransaction {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for (path, prior) in &self.state {
            let result = match prior {
                Some(bytes) => write_state(path, bytes),
                None => match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.into()),
                },
            };
            if let Err(error) = result {
                tracing::error!(path = %path.display(), %error, "Failed to restore runtime publisher authority after cancelled publication");
            }
        }
    }
}

/// The caller invokes this only after its existing publisher/checksum verification.
pub(crate) fn record_download(
    runtime: &str,
    version: &str,
    destination: &Path,
    archive: &Path,
    source: &str,
) -> Result<PublisherTransaction> {
    let destination = canonical_destination(destination)?;
    source_url(source)?;
    let transaction = PublisherTransaction::begin(&destination)?;
    let identity = InstallIdentity {
        schema_version: 1,
        runtime: runtime.to_owned(),
        requested: version.to_owned(),
        version: version.to_owned(),
        vendor: vendor(runtime).to_owned(),
        build: String::new(),
        source_url: source.to_owned(),
        artifact_sha256: file_digest(archive, MAX_TREE_BYTES)?.0,
        components: BTreeMap::new(),
    };
    write_state(
        &state_path(&destination, "identity")?,
        &serde_json::to_vec(&identity)?,
    )?;
    Ok(transaction)
}

pub(crate) fn record_manifest(
    runtime: &str,
    requested: &str,
    destination: &Path,
    source: &str,
    manifest: &[u8],
) -> Result<PublisherTransaction> {
    let destination = canonical_destination(destination)?;
    source_url(source)?;
    let transaction = PublisherTransaction::begin(&destination)?;
    ensure!(
        manifest.len() <= 16 * 1024 * 1024,
        "Runtime publisher manifest exceeds its bound"
    );
    let identity = InstallIdentity {
        schema_version: 1,
        runtime: runtime.to_owned(),
        requested: requested.to_owned(),
        version: requested.to_owned(),
        vendor: vendor(runtime).to_owned(),
        build: String::new(),
        source_url: source.to_owned(),
        artifact_sha256: hex::encode(Sha256::digest(manifest)),
        components: BTreeMap::new(),
    };
    write_state(
        &state_path(&destination, "identity")?,
        &serde_json::to_vec(&identity)?,
    )?;
    Ok(transaction)
}

pub(crate) fn record_exact_release(
    destination: &Path,
    version: &str,
    build: &str,
    components: BTreeMap<String, String>,
) -> Result<()> {
    text(version, 128)?;
    let destination = canonical_destination(destination)?;
    let mut identity =
        read_identity(&destination)?.context("Runtime verified publisher identity is missing")?;
    version.clone_into(&mut identity.version);
    build.clone_into(&mut identity.build);
    identity.components = components;
    write_state(
        &state_path(&destination, "identity")?,
        &serde_json::to_vec(&identity)?,
    )
}

#[cfg(any(feature = "pgp", test))]
pub(crate) fn validate_java_release(tree: &Path, destination: &Path) -> Result<()> {
    let Some(raw) = read_regular(&tree.join("release"), 1024 * 1024)? else {
        return Ok(());
    };
    let release = std::str::from_utf8(&raw)?;
    let declared = release
        .lines()
        .find_map(|line| line.strip_prefix("JAVA_VERSION=\""))
        .and_then(|value| value.strip_suffix('"'));
    if let Some(declared) = declared {
        let declared = declared.split('+').next().unwrap_or(declared);
        let declared = match declared.strip_prefix("1.8.0_") {
            Some(update)
                if !update.is_empty() && update.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                format!("8.0.{update}")
            }
            _ => declared.to_owned(),
        };
        let identity = read_identity(&canonical_destination(destination)?)?
            .context("Java publisher identity is missing")?;
        let api_version = identity.version.split('+').next();
        // Adoptium's API encodes the fourth version component in its semver
        // build metadata. The exact release tag keeps the patch component.
        let version = identity
            .build
            .strip_prefix("jdk-")
            .and_then(|tag| tag.split_once('+'))
            .filter(|(tag_version, build)| {
                !build.is_empty()
                    && build.bytes().all(|byte| byte.is_ascii_digit())
                    && tag_version.rsplit_once('.').is_some_and(|(base, patch)| {
                        Some(base) == api_version
                            && !patch.is_empty()
                            && patch.bytes().all(|byte| byte.is_ascii_digit())
                    })
            })
            .map(|(tag_version, _)| tag_version)
            .or(api_version);
        ensure!(
            version == Some(declared.as_str()),
            "Java archive release disagrees with exact publisher metadata"
        );
    }
    Ok(())
}

pub(crate) fn file_digest(path: &Path, limit: u64) -> Result<(String, u64)> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() <= limit,
        "Runtime content is not a bounded regular file"
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut count = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        count += read as u64;
        ensure!(count <= limit, "Runtime content exceeds its byte budget");
        hasher.update(&buffer[..read]);
    }
    let after = file.metadata()?;
    ensure!(
        before.len() == after.len()
            && before.modified()? == after.modified()?
            && count == after.len(),
        "Runtime content changed while being reviewed"
    );
    Ok((hex::encode(hasher.finalize()), count))
}

fn tree_digest(root: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = fs::symlink_metadata(root)?;
    ensure!(
        metadata.is_dir() && !metadata.is_symlink(),
        "Runtime advisory tree is not a real directory"
    );
    let canonical = root.canonicalize()?;
    let mut pending = vec![root.to_path_buf()];
    let mut rows = BTreeMap::new();
    let mut bytes = 0_u64;
    let mut entries = 0_usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let relative = path.strip_prefix(root)?.to_path_buf();
            if relative.components().count() == 1
                && OWNED_MARKERS.iter().any(|name| relative == Path::new(name))
            {
                continue;
            }
            entries += 1;
            ensure!(
                entries <= MAX_TREE_ENTRIES,
                "Runtime inventory exceeds its entry budget"
            );
            let metadata = fs::symlink_metadata(&path)?;
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_dir() {
                rows.insert(relative, ("directory", mode, String::new(), 0));
                pending.push(path);
            } else if metadata.is_file() {
                let (hash, size) = if relative == Path::new(".omg-npm-advisory-review.json") {
                    let raw =
                        read_regular(&path, MAX_REPORT)?.context("Missing npm advisory review")?;
                    let mut receipt: serde_json::Value = serde_json::from_slice(&raw)?;
                    let object = receipt
                        .as_object_mut()
                        .context("Invalid npm advisory review object")?;
                    let checked: jiff::Timestamp = object
                        .remove("reviewed_at")
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .context("Missing npm review timestamp")?
                        .parse()?;
                    fresh(checked, jiff::Timestamp::now())?;
                    let semantic = serde_json::to_vec(&receipt)?;
                    (
                        hex::encode(Sha256::digest(&semantic)),
                        semantic.len() as u64,
                    )
                } else {
                    file_digest(&path, MAX_TREE_BYTES.saturating_sub(bytes))?
                };
                bytes += size;
                rows.insert(relative, ("file", mode, hash, size));
            } else if metadata.is_symlink() {
                let target = fs::read_link(&path)?;
                let resolved = path.canonicalize()?;
                ensure!(
                    resolved.starts_with(&canonical),
                    "Runtime advisory inventory contains an escaping link"
                );
                rows.insert(
                    relative,
                    (
                        "symlink",
                        mode,
                        target
                            .to_str()
                            .context("Runtime link is not UTF-8")?
                            .to_owned(),
                        0,
                    ),
                );
            } else {
                anyhow::bail!("Runtime advisory inventory contains a special file");
            }
        }
    }
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&rows)?)))
}

fn verify_pi_dependency(tree: &Path) -> Result<()> {
    let bytes = read_regular(&tree.join(".omg-npm-advisory-review.json"), MAX_REPORT)?
        .context("Pi npm advisory receipt is missing; reinstall through reviewed npm")?;
    let receipt: serde_json::Value = serde_json::from_slice(&bytes)?;
    let reviewed: jiff::Timestamp = receipt["reviewed_at"]
        .as_str()
        .context("Pi npm advisory review has no freshness timestamp")?
        .parse()?;
    fresh(reviewed, jiff::Timestamp::now())?;
    let node_root = PathBuf::from(
        receipt["node_root"]
            .as_str()
            .context("Pi npm advisory review has no managed Node identity")?,
    );
    let node_version = receipt["node_version"]
        .as_str()
        .context("Pi npm advisory review has no Node version")?;
    ensure!(
        node_root.is_absolute()
            && node_root.file_name().and_then(|name| name.to_str()) == Some(node_version),
        "Pi npm advisory Node identity mismatch"
    );
    let node_admission = admit_installed("node", &node_root, ReviewMode::CachedOnly)?;
    let node_path = PathBuf::from(
        receipt["node_path"]
            .as_str()
            .context("Pi npm advisory review has no Node executable path")?,
    );
    ensure!(
        node_root.canonicalize()? == node_root
            && node_path.is_absolute()
            && node_path.starts_with(&node_root)
            && node_path == node_root.join("bin/node").canonicalize()?,
        "Pi npm advisory Node executable no longer matches the reviewed canonical path"
    );
    let expected = receipt["runtime_content_sha256"]
        .as_str()
        .context("Pi npm advisory review has no complete Node/npm content identity")?;
    digest(expected)?;
    let identity = crate::core::security::npm::manager_identity(&node_root)?;
    ensure!(
        hex::encode(Sha256::digest(serde_json::to_vec(&identity)?)) == expected,
        "Pi Node/npm implementation changed since tool review; run explicit omg use pi <version> to re-review its dependencies"
    );
    node_admission.verify(&node_root)
}

#[cfg(test)]
struct FixtureSource;
#[cfg(test)]
impl RuntimeEvidenceSource for FixtureSource {
    fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
        fixture_runtime_report(query)
    }
}

#[cfg(test)]
pub(crate) fn fixture_runtime_report(query: &RuntimeQuery) -> Result<Vec<u8>> {
    // Model already-fetched evidence; completion-time ordering has a dedicated regression.
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 1)?;
    Ok(serde_json::to_vec(&Envelope {
        schema_version: 1,
        identity: query.clone(),
        checked_at: now,
        coverage: Coverage::Assessed,
        findings: Vec::new(),
        gaps: Vec::new(),
        sources: vec![SourceReceipt {
            name: "controlled-runtime-fixture".to_owned(),
            url: "https://github.com/omg-cli/omg".to_owned(),
            revision: Some("fixture-v1".to_owned()),
            payload_sha256: hex::encode(Sha256::digest(b"controlled runtime fixture")),
            checked_at: now,
            complete: true,
        }],
    })?)
}

#[cfg(test)]
fn fixture_exact_version(runtime: &str, requested: &str) -> Result<String> {
    let normalized = requested.trim_start_matches('v');
    let coordinate = if runtime == "rust" {
        normalized.split('-').next().unwrap_or(normalized)
    } else {
        normalized
    };
    if runtime == "rust"
        && !coordinate
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
    {
        return Ok("1.78.0".to_owned());
    }
    let numeric = coordinate.split('+').next().unwrap_or(coordinate);
    if numeric
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        let mut exact = numeric.to_owned();
        for _ in numeric.split('.').count()..3 {
            exact.push_str(".0");
        }
        if let Some((_, build)) = coordinate.split_once('+') {
            exact.push('+');
            exact.push_str(build);
        }
        return Ok(exact);
    }
    anyhow::bail!("Controlled runtime fixture has no exact numeric coordinate: {requested}")
}

#[cfg(test)]
pub(crate) fn fixture_install_identity(runtime: &str, version_dir: &Path) -> Result<()> {
    let version = version_dir
        .file_name()
        .and_then(|value| value.to_str())
        .context("Fixture runtime version missing")?;
    let destination = canonical_destination(version_dir)?;
    let identity = InstallIdentity {
        schema_version: 1,
        runtime: runtime.to_owned(),
        requested: version.to_owned(),
        version: fixture_exact_version(runtime, version)?,
        vendor: vendor(runtime).to_owned(),
        build: "owned-test-fixture".to_owned(),
        source_url: "https://github.com/omg-cli/omg".to_owned(),
        artifact_sha256: tree_digest(version_dir)?,
        components: BTreeMap::new(),
    };
    let path = state_path(&destination, "identity")?;
    write_state(&path, &serde_json::to_vec(&identity)?)?;
    super::common::mark_test_runtime_complete(version_dir)
}

#[cfg(test)]
pub(crate) fn fixture_bind_candidate(
    runtime: &str,
    requested: &str,
    tree: &Path,
    destination: &Path,
) -> Result<()> {
    let published = tree == destination;
    let destination = canonical_destination(destination)?;
    let version = fixture_exact_version(runtime, requested)?;
    let identity = InstallIdentity {
        schema_version: 1,
        runtime: runtime.to_owned(),
        requested: requested.to_owned(),
        version,
        vendor: vendor(runtime).to_owned(),
        build: "controlled fixture build".to_owned(),
        source_url: "https://github.com/omg-cli/omg".to_owned(),
        artifact_sha256: tree_digest(tree)?,
        components: BTreeMap::new(),
    };
    let path = state_path(&destination, "identity")?;
    write_state(&path, &serde_json::to_vec(&identity)?)?;
    if published {
        super::common::mark_test_runtime_complete(tree)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fixture_prepare(
    runtime: &str,
    requested: &str,
    tree: &Path,
    destination: &Path,
) -> Result<RuntimeAdmission> {
    fixture_bind_candidate(runtime, requested, tree, destination)?;
    RuntimeSecurity::fixture().prepare_staged(runtime, requested, tree, destination)
}

#[cfg(test)]
mod tests;
