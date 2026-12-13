use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// The reader requires non-writable group and other bits. Set up the
// successful cases independently of the process-wide umask.
fn write_metadata_fixture(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> Result<()> {
    crate::core::safe_ops::atomic_write_file_sync_private(path.as_ref(), contents.as_ref())
}

#[test]
fn runtime_metadata_refuses_group_writes_even_for_the_file_owner() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("release");
    write_metadata_fixture(&path, b"fixture")?;
    assert_eq!(read_regular(&path, 64)?, Some(b"fixture".to_vec()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    let error = read_regular(&path, 64).expect_err("group-writable metadata must be refused");
    assert!(
        error
            .to_string()
            .contains("Unsafe runtime advisory metadata")
    );
    Ok(())
}

#[test]
fn occupied_advisory_destination_names_the_untouched_file() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let destination = temp.path().join("24.0.0");
    fs::write(&destination, b"occupied")?;
    let error = canonical_destination(&destination).unwrap_err();
    assert!(error.to_string().contains("if you own it, move it aside"));
    assert!(
        error
            .to_string()
            .contains(&destination.display().to_string())
    );
    assert_eq!(fs::read(destination)?, b"occupied");
    Ok(())
}

#[test]
#[ignore = "requires the fixed public advisory provider; selected explicitly by genuine Node coverage"]
fn public_http_source_provides_complete_node_evidence() {
    assert!(
        std::env::var("OMG_RUN_NETWORK_TESTS").as_deref() == Ok("1"),
        "Public runtime source probe requires explicit network-test selection"
    );
    let query = RuntimeQuery {
        runtime: "node".into(),
        vendor: "nodejs".into(),
        version: "26.13.1".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
    };
    let bytes = HttpSource
        .read(&query)
        .expect("read the fixed public runtime advisory source");
    let report: Envelope =
        serde_json::from_slice(&bytes).expect("decode the actual public runtime source response");
    validate_envelope(&report, &query, jiff::Timestamp::now())
        .expect("validate exact public Node identity, freshness and source evidence");
    assert_eq!(
        report.coverage,
        Coverage::Assessed,
        "Public Node advisory source must provide complete assessed evidence"
    );
    assert!(
            report.sources.iter().any(|source| {
                source.complete && source.url == "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
            }),
            "Public runtime report must retain its complete official Node source receipt"
        );
    println!(
        "OMG_RUNTIME_PUBLIC_SOURCE_PROBE={}",
        serde_json::json!({
            "schema_version": 1,
            "identity": report.identity,
            "checked_at": report.checked_at,
            "sources": report.sources,
            "findings_count": report.findings.len(),
        })
    );
}

struct CountingSource {
    calls: AtomicUsize,
}
impl RuntimeEvidenceSource for CountingSource {
    fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        fixture_runtime_report(query)
    }
}

fn node_fixture() -> Result<(tempfile::TempDir, PathBuf)> {
    node_fixture_with_owner(tempfile::tempdir()?)
}

fn node_fixture_with_owner(owner: tempfile::TempDir) -> Result<(tempfile::TempDir, PathBuf)> {
    let root = owner.path().join("versions/node/24.22.3");
    fs::create_dir_all(root.join("bin"))?;
    fs::create_dir_all(root.join("lib/node_modules/npm/lib"))?;
    fs::write(root.join("bin/node"), b"controlled node executable")?;
    fs::write(
        root.join("lib/node_modules/npm/lib/install.js"),
        b"controlled imported npm implementation",
    )
    .expect("controlled Node tree fixture setup failed");
    fixture_install_identity("node", &root)?;
    let root = root.canonicalize()?;
    Ok((owner, root))
}

#[test]
fn provider_completion_timestamp_is_validated_after_transport_returns() -> Result<()> {
    struct DelayedSource(jiff::Timestamp);
    impl RuntimeEvidenceSource for DelayedSource {
        fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let mut report: Envelope = serde_json::from_slice(
                &fixture_runtime_report(query).expect("controlled delayed report"),
            )
            .expect("controlled delayed report schema");
            let completed = jiff::Timestamp::now();
            assert!(
                completed > self.0,
                "timing fixture must advance beyond request start"
            );
            report.checked_at = completed;
            for source in &mut report.sources {
                source.checked_at = completed;
            }
            Ok(serde_json::to_vec(&report).expect("serialize controlled completion timestamp"))
        }
    }
    let (_owner, root) = node_fixture()?;
    let identity = read_identity(&root)?;
    let (query, _) = resolve_identity("node", "24.22.3", &root, identity.as_ref())?;
    let started = jiff::Timestamp::now();
    let report = read_report(&DelayedSource(started), &query, None);
    assert!(report.checked_at > started);
    assert_eq!(
        report.coverage,
        Coverage::Assessed,
        "evidence checked while handling a request must not be labeled future-dated against request-start time"
    );
    Ok(())
}

#[test]
fn failed_same_version_publication_preserves_prior_advisory_authority() -> Result<()> {
    let (owner, root) = node_fixture()?;
    RuntimeSecurity::fixture()
        .installed("node", &root, ReviewMode::FreshAttended)?
        .verify(&root)?;
    let identity_before = read_regular(&state_path(&root, "identity")?, MAX_REPORT)?;
    let admission_before = read_regular(&state_path(&root, "admission")?, MAX_REPORT * 2)?;
    {
        let archive = owner.path().join("controlled-verified-archive");
        fs::write(&archive, b"controlled replacement archive")?;
        let _publisher = record_download(
            "node",
            "24.22.3",
            &root,
            &archive,
            "https://nodejs.org/dist/v24.22.3/controlled.tar.gz",
        )
        .expect("same-version rollback fixture setup failed");
        let staging = super::super::common::begin_staged_install(
            root.parent().context("Missing versions directory")?,
        )
        .expect("same-version rollback fixture setup failed");
        fs::create_dir(staging.path().join("bin"))?;
        fs::write(
            staging.path().join("bin/node"),
            b"different verified candidate",
        )
        .expect("same-version rollback fixture setup failed");
        RuntimeSecurity::fixture().prepare_staged("node", "24.22.3", staging.path(), &root)?;
        assert!(
            super::super::common::complete_staged_install(&staging, &root, "24.22.3").is_err(),
            "existing installation must not be clobbered"
        );
    }
    assert_eq!(
        read_regular(&state_path(&root, "identity")?, MAX_REPORT)?,
        identity_before,
        "failed publication changed the active publisher identity"
    );
    assert_eq!(
        read_regular(&state_path(&root, "admission")?, MAX_REPORT * 2)?,
        admission_before,
        "failed publication changed active advisory authority"
    );
    admit_installed("node", &root, ReviewMode::CachedOnly)?.verify(&root)?;
    Ok(())
}

#[test]
fn candidate_owner_excludes_competing_admission_and_releases_after_cancel() -> Result<()> {
    let (owner, root) = node_fixture()?;
    RuntimeSecurity::fixture().installed("node", &root, ReviewMode::FreshAttended)?;
    let archive = owner.path().join("controlled-verified-archive");
    fs::write(&archive, b"controlled archive")?;
    let publisher = record_download(
        "node",
        "24.22.3",
        &root,
        &archive,
        "https://nodejs.org/dist/controlled.tar.gz",
    )
    .expect("candidate cancellation fixture setup failed");
    assert!(
        admit_installed("node", &root, ReviewMode::CachedOnly).is_err(),
        "concurrent selection must not read a provisional publisher identity"
    );
    assert!(
        record_download(
            "node",
            "24.22.3",
            &root,
            &archive,
            "https://nodejs.org/dist/controlled.tar.gz"
        )
        .is_err(),
        "two candidates must not overwrite the same publisher state"
    );
    drop(publisher);
    admit_installed("node", &root, ReviewMode::CachedOnly)?.verify(&root)?;
    Ok(())
}

#[test]
fn successful_publication_commits_candidate_authority() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let versions = owner.path().join("versions/node");
    let staging = super::super::common::begin_staged_install(&versions)?;
    fs::create_dir(staging.path().join("bin"))?;
    fs::write(staging.path().join("bin/node"), b"controlled candidate")?;
    let root = versions.join("24.22.3");
    let archive = owner.path().join("controlled-verified-archive");
    fs::write(&archive, b"controlled archive")?;
    let publisher = record_download(
        "node",
        "24.22.3",
        &root,
        &archive,
        "https://nodejs.org/dist/controlled.tar.gz",
    )
    .expect("candidate publication fixture setup failed");
    RuntimeSecurity::fixture().prepare_staged("node", "24.22.3", staging.path(), &root)?;
    super::super::common::complete_staged_install(&staging, &root, "24.22.3")?;
    publisher.commit();
    admit_installed("node", &root, ReviewMode::CachedOnly)?.verify(&root)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn changed_publisher_identity_cannot_silently_rebind_unchanged_installed_bytes() -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    const NAME: &str = "runtimes::security::tests::changed_publisher_identity_cannot_silently_rebind_unchanged_installed_bytes";
    const CHILD: &str = "OMG_RUNTIME_IDENTITY_RECHECK_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, NAME)
            .process_group(0)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(
            output.status.success(),
            "Identity-change security regression failed: {stdout}\n{stderr}"
        );
        return Ok(());
    }
    let (_owner, root) = node_fixture()?;
    let source = Arc::new(CountingSource {
        calls: AtomicUsize::new(0),
    });
    let security = RuntimeSecurity::with_source(source.clone());
    security.installed("node", &root, ReviewMode::FreshAttended)?;
    let initial_calls = source.calls.load(Ordering::SeqCst);
    let admission_before = read_regular(&state_path(&root, "admission")?, MAX_REPORT * 2)?;
    let mut identity = read_identity(&root)?.context("Missing publisher fixture identity")?;
    identity.artifact_sha256 =
        hex::encode(Sha256::digest(b"different provisional publisher archive"));
    write_state(
        &state_path(&root, "identity")?,
        &serde_json::to_vec(&identity)?,
    )
    .expect("publisher identity change fixture setup failed");
    let error = security
            .installed("node", &root, ReviewMode::FreshAttended)
            .err()
            .context("changed publisher identity silently rebound installed bytes without Unknown acceptance")?;
    ensure!(
        format!("{error:#}").contains("Security"),
        "Expected explicit security acceptance refusal, got {error:#}"
    );
    ensure!(
        source.calls.load(Ordering::SeqCst) > initial_calls,
        "Changed identity incorrectly reused cached authority"
    );
    assert_eq!(
        read_regular(&state_path(&root, "admission")?, MAX_REPORT * 2)?,
        admission_before,
        "unaccepted identity change replaced previous advisory authority"
    );
    Ok(())
}

#[test]
fn java8_archive_release_matches_exact_adoptium_coordinate() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let versions = owner.path().join("versions/java");
    fs::create_dir_all(&versions)?;
    let destination = versions.join("8");
    let archive = owner.path().join("controlled-java8-archive");
    fs::write(&archive, b"controlled Java8 publisher archive")?;
    let _publisher = record_download(
            "java",
            "8",
            &destination,
            &archive,
            "https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u452-b09/controlled.tar.gz",
        ).expect("Java8 publisher fixture setup failed");
    record_exact_release(&destination, "8.0.452+9", "jdk8u452-b09", BTreeMap::new())?;
    let staging = super::super::common::begin_staged_install(&versions)?;
    write_metadata_fixture(
        staging.path().join("release"),
        "JAVA_VERSION=\"1.8.0_452\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n",
    )
    .expect("Java8 publisher fixture setup failed");
    validate_java_release(staging.path(), &destination)
        .context("historical Java8 JAVA_VERSION must match its exact Adoptium semver coordinate")
        .expect("Java8 publisher fixture setup failed");
    Ok(())
}

#[cfg(unix)]
#[test]
fn cached_pi_refuses_a_different_independently_admitted_node_implementation() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let (owner, node) = node_fixture()?;
    fs::create_dir_all(node.join("lib/node_modules/npm/bin"))?;
    fs::write(
        node.join("lib/node_modules/npm/package.json"),
        br#"{"name":"npm","version":"11.15.0"}"#,
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::write(
        node.join("lib/node_modules/npm/bin/npm-cli.js"),
        b"controlled npm entry point",
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::set_permissions(node.join("bin/node"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(
        node.join("lib/node_modules/npm/bin/npm-cli.js"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("Pi dependency binding fixture setup failed");
    symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        node.join("bin/npm"),
    )
    .expect("Pi dependency binding fixture setup failed");
    fixture_install_identity("node", &node)?;
    RuntimeSecurity::fixture().installed("node", &node, ReviewMode::FreshAttended)?;
    let original_manager = crate::core::security::npm::manager_identity(&node)?;
    let pi = owner.path().join("versions/pi/0.83.0");
    fs::create_dir_all(pi.join("bin"))?;
    fs::write(pi.join("bin/pi"), b"controlled Pi launcher")?;
    write_metadata_fixture(
            pi.join(".omg-npm-advisory-review.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version":2,"package":"@earendil-works/pi-coding-agent@0.83.0",
                "reviewed_at":jiff::Timestamp::now().to_string(),"node_root":&node,"node_version":"24.22.3",
                "node_path":node.join("bin/node"),"runtime_content_sha256":hex::encode(Sha256::digest(serde_json::to_vec(&original_manager)?))
            })).expect("serialize exact Pi dependency receipt"),
        ).expect("Pi dependency binding fixture setup failed");
    fixture_prepare("pi", "0.83.0", &pi, &pi)?;
    admit_installed("pi", &pi, ReviewMode::CachedOnly)?.verify(&pi)?;
    let versions = node.parent().context("Missing Node versions directory")?;
    let staging = super::super::common::begin_staged_install(versions)?;
    fs::create_dir_all(staging.path().join("bin"))?;
    fs::create_dir_all(staging.path().join("lib/node_modules/npm/bin"))?;
    fs::write(
        staging.path().join("lib/node_modules/npm/package.json"),
        br#"{"name":"npm","version":"11.15.0"}"#,
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::create_dir_all(staging.path().join("lib/node_modules/npm/lib"))?;
    fs::write(
        staging.path().join("bin/node"),
        b"controlled node executable",
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::write(
        staging.path().join("lib/node_modules/npm/bin/npm-cli.js"),
        b"controlled npm entry point",
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::write(
        staging.path().join("lib/node_modules/npm/lib/install.js"),
        b"new independently reviewed npm implementation",
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::set_permissions(
        staging.path().join("bin/node"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("Pi dependency binding fixture setup failed");
    fs::set_permissions(
        staging.path().join("lib/node_modules/npm/bin/npm-cli.js"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("Pi dependency binding fixture setup failed");
    symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        staging.path().join("bin/npm"),
    )
    .expect("Pi dependency binding fixture setup failed");
    let archive = owner.path().join("controlled-new-node-archive");
    fs::write(
        &archive,
        b"independently authenticated replacement Node archive",
    )
    .expect("Pi dependency binding fixture setup failed");
    let publisher = record_download(
        "node",
        "24.22.3",
        &node,
        &archive,
        "https://nodejs.org/dist/controlled.tar.gz",
    )
    .expect("Pi dependency binding fixture setup failed");
    RuntimeSecurity::fixture().prepare_staged("node", "24.22.3", staging.path(), &node)?;
    super::super::common::replace_staged_install(&staging, &node, "24.22.3")?;
    publisher.commit();
    admit_installed("node", &node, ReviewMode::CachedOnly)?.verify(&node)?;
    assert!(
        admit_installed("pi", &pi, ReviewMode::CachedOnly).is_err(),
        "cached Pi reused an old npm receipt against a different independently admitted Node/npm implementation"
    );
    Ok(())
}

#[test]
fn rust_foreign_host_uses_artifact_platform_and_unknown_host_requires_review() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let requested = "1.93.1-aarch64-unknown-linux-gnu".to_owned();
    let mut identity = InstallIdentity {
        schema_version: 1,
        runtime: "rust".into(),
        requested,
        version: "1.93.1".into(),
        vendor: "rust-lang".into(),
        build: "controlled foreign host compiler".into(),
        source_url: "https://static.rust-lang.org/dist/channel-rust-1.93.1.toml".into(),
        artifact_sha256: hex::encode(Sha256::digest(b"controlled compiler manifest")),
        components: BTreeMap::new(),
    };
    for (host, os, arch) in [
        ("x86_64-unknown-linux-gnu", "linux", "x86_64"),
        ("aarch64-unknown-linux-gnu", "linux", "aarch64"),
        ("x86_64-apple-darwin", "macos", "x86_64"),
        ("aarch64-apple-darwin", "macos", "aarch64"),
    ] {
        identity.requested = format!("1.93.1-{host}");
        let (query, gap) =
            resolve_identity("rust", &identity.requested, owner.path(), Some(&identity))?;
        assert_eq!(
            query.arch, arch,
            "advisory architecture must follow the artifact host"
        );
        assert_eq!(query.os, os);
        assert!(
            gap.is_none(),
            "supported compiler host must retain exact identity: {gap:?}"
        );
    }
    identity.requested = "1.93.1-x86_64-acme-unrecognized".into();
    let (_, gap) = resolve_identity("rust", &identity.requested, owner.path(), Some(&identity))?;
    assert!(
        gap.is_some(),
        "unmapped compiler host must not inherit a clean current-host assessment"
    );
    Ok(())
}

#[test]
fn attended_provider_unknown_keeps_exact_acceptance_without_local_integrity_gaps() {
    const NAME: &str = "runtimes::security::tests::attended_provider_unknown_keeps_exact_acceptance_without_local_integrity_gaps";
    let Ok(mode) = std::env::var("OMG_RUNTIME_PROVIDER_UNKNOWN_FIXTURE") else {
        const DRIVER: &str = r"
import importlib.util, sys, time
from pathlib import Path
spec = importlib.util.spec_from_file_location('runtime_review_terminal', sys.argv[2])
terminal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(terminal)
command = [str(Path(sys.argv[1]).resolve()), '--exact', sys.argv[3], '--nocapture', '--test-threads=1']
code, transcript, receipt = terminal.run_terminal(command, 'node', '24.22.3', time.monotonic() + 30)
assert code == 0 and b'1 passed; 0 failed' in transcript, transcript.decode(errors='replace')
assert b'Controlled vendor feed coverage unavailable' in transcript, transcript.decode(errors='replace')
reviews = receipt['accepted_reviews']
assert len(reviews) == len(set(reviews)) == int(sys.argv[4]), transcript.decode(errors='replace')
";
        for (mode, expected) in [
            ("stable", "1"),
            ("changed", "2"),
            ("cleared", "1"),
            ("unstable", "3"),
        ] {
            let output = std::process::Command::new(
                crate::core::privilege::root_controlled_program_path("python3")
                    .expect("existing terminal fixture Python"),
            )
            .arg("-c")
            .arg(DRIVER)
            .arg(std::env::current_exe().expect("current runtime fixture executable"))
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("scripts/qemu-runtime-advisory-oracle.py"),
            )
            .args([NAME, expected])
            .env("OMG_RUNTIME_PROVIDER_UNKNOWN_FIXTURE", mode)
            .output()
            .expect("run real controlling-PTY runtime review");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{mode}: {stdout}\n{stderr}");
        }
        return;
    };
    struct UnknownSource {
        calls: AtomicUsize,
        mode: String,
    }
    impl RuntimeEvidenceSource for UnknownSource {
        fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
            let round = self.calls.fetch_add(1, Ordering::SeqCst);
            let mut report: Envelope = serde_json::from_slice(
                &fixture_runtime_report(query).expect("controlled exact runtime report"),
            )
            .expect("controlled runtime report schema");
            if self.mode != "cleared" || round == 0 {
                report.coverage = Coverage::Unknown;
                report.gaps = vec!["Controlled vendor feed coverage unavailable".into()];
            }
            if self.mode == "changed" && round > 0 {
                report
                    .gaps
                    .push("A required source changed during review".into());
            } else if self.mode == "unstable" {
                report
                    .gaps
                    .push(format!("Coverage changed again at refresh {round}"));
            }
            Ok(serde_json::to_vec(&report).expect("controlled provider Unknown report"))
        }
    }
    let (_owner, root) = node_fixture().expect("exact publisher-owned Node fixture");
    let identity = read_identity(&root).expect("read controlled publisher identity");
    let (_, gap) = resolve_identity("node", "24.22.3", &root, identity.as_ref())
        .expect("resolve exact supported Node identity");
    assert!(
        gap.is_none(),
        "fixture must not introduce a local identity gap"
    );
    let source = Arc::new(UnknownSource {
        calls: AtomicUsize::new(0),
        mode: mode.clone(),
    });
    let security = RuntimeSecurity::with_source(source.clone());
    let result = security.installed("node", &root, ReviewMode::FreshAttended);
    if mode == "unstable" {
        let error = result.expect_err("a changing report must exhaust the review bound");
        assert!(error.to_string().contains("kept changing"), "{error:#}");
        assert_eq!(source.calls.load(Ordering::SeqCst), 4);
        assert!(load_cache(&root).expect("read fixture cache").is_none());
        return;
    }
    let admission = result.expect("explicitly accepted current provider Unknown evidence");
    let expected_reads = if mode == "changed" { 3 } else { 2 };
    let expected_coverage = if mode == "cleared" {
        Coverage::Assessed
    } else {
        Coverage::Unknown
    };
    assert_eq!(source.calls.load(Ordering::SeqCst), expected_reads);
    assert_eq!(admission.record.report.coverage, expected_coverage);
    assert!(admission.record.local_gaps.is_empty());
    assert_eq!(
        admission.record.accepted_review.is_some(),
        mode != "cleared"
    );
    admission
        .verify(&root)
        .expect("verify exact accepted authority");
    let cached = security
        .installed("node", &root, ReviewMode::CachedOnly)
        .expect("reuse exact accepted Unknown authority without another prompt");
    assert_eq!(source.calls.load(Ordering::SeqCst), expected_reads);
    assert_eq!(cached.record.report.coverage, expected_coverage);
    assert!(cached.record.local_gaps.is_empty());
    assert_eq!(
        cached.record.accepted_review,
        admission.record.accepted_review
    );
    cached
        .verify(&root)
        .expect("verify unchanged cached Unknown authority");
}

#[test]
fn accepted_local_integrity_gap_survives_provider_refresh_until_verified_replacement() -> Result<()>
{
    let (owner, root) = node_fixture()?;
    let source = Arc::new(CountingSource {
        calls: AtomicUsize::new(0),
    });
    let security = RuntimeSecurity::with_source(source.clone());
    security.installed("node", &root, ReviewMode::FreshAttended)?;
    fs::write(
        root.join("lib/node_modules/npm/lib/install.js"),
        b"modified local implementation",
    )
    .expect("durable integrity gap fixture setup failed");
    let mut record = load_cache(&root)?.context("Missing fixture admission")?;
    record.content_sha256 = tree_digest(&root)?;
    record.local_gaps = vec!["Installed runtime content differs from the previous verified content; its declared version no longer establishes unchanged publisher identity".to_owned()];
    record.report.coverage = Coverage::Unknown;
    record.report.gaps = record.local_gaps.clone();
    let review =
        AdvisoryRiskReview::new_with_unknown(&assessments(&record.report)?, &context(&record)?)
            .expect("construct local integrity review fixture")
            .context("Expected local integrity review")?;
    let accepted = review.accept(&format!("accept {}", review.id()))?;
    ensure!(
        accepted.matches(&review),
        "Controlled fixture did not accept exact Unknown review"
    );
    record.accepted_review = Some(review.id().to_owned());
    let expired =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - MAX_AGE_SECONDS - 1)?;
    record.report.checked_at = expired;
    for receipt in &mut record.report.sources {
        receipt.checked_at = expired;
    }
    save_cache(&record)?;
    let initial_calls = source.calls.load(Ordering::SeqCst);
    let refreshed = security.installed("node", &root, ReviewMode::FreshAttended)?;
    assert!(source.calls.load(Ordering::SeqCst) > initial_calls);
    assert_eq!(
        refreshed.record.report.coverage,
        Coverage::Unknown,
        "clean vendor version evidence cannot authenticate locally changed bytes after acceptance"
    );
    assert_eq!(refreshed.record.local_gaps, record.local_gaps);
    let versions = root.parent().context("Missing versions directory")?;
    let staging = super::super::common::begin_staged_install(versions)?;
    super::super::common::copy_regular_tree(&root, staging.path(), true)?;
    fs::write(
        staging.path().join("lib/node_modules/npm/lib/install.js"),
        b"verified replacement implementation",
    )
    .expect("durable integrity gap fixture setup failed");
    let archive = owner.path().join("controlled-authenticated-repair-archive");
    fs::write(&archive, b"controlled authenticated repair")?;
    let publisher = record_download(
        "node",
        "24.22.3",
        &root,
        &archive,
        "https://nodejs.org/dist/controlled.tar.gz",
    )
    .expect("durable integrity gap fixture setup failed");
    security.prepare_staged("node", "24.22.3", staging.path(), &root)?;
    super::super::common::replace_staged_install(&staging, &root, "24.22.3")?;
    publisher.commit();
    let repaired = security.installed("node", &root, ReviewMode::CachedOnly)?;
    assert_eq!(repaired.record.report.coverage, Coverage::Assessed);
    assert!(repaired.record.local_gaps.is_empty());
    Ok(())
}

#[test]
fn selected_path_refuses_pending_install_with_valid_admission() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    RuntimeSecurity::fixture().installed("node", &root, ReviewMode::FreshAttended)?;
    let marker = root.join(super::super::common::INSTALL_PENDING_MARKER);
    fs::write(&marker, [])?;
    assert!(admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly).is_err());
    fs::remove_file(marker)?;
    admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly)?;
    Ok(())
}

#[test]
fn cached_admission_shares_validation_and_excludes_writers() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    let security = RuntimeSecurity::fixture();
    security.installed("node", &root, ReviewMode::FreshAttended)?;
    let reading = lock_admission(&root, RuntimeLockMode::Use)?;
    let concurrent = admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly)?;
    concurrent.verify_before_execution()?;
    assert!(PublisherTransaction::begin(&root).is_err());
    assert!(
        security
            .installed("node", &root, ReviewMode::FreshAttended)
            .is_err()
    );
    drop(reading);
    drop(concurrent);

    let publishing = PublisherTransaction::begin(&root)?;
    assert!(admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly).is_err());
    publishing.commit();
    fs::write(root.join("bin/node"), b"changed")?;
    assert!(admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly).is_err());
    Ok(())
}

#[test]
fn simultaneous_selected_tasks_share_use_but_exclude_mutation_until_both_release() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    RuntimeSecurity::fixture().installed("node", &root, ReviewMode::FreshAttended)?;
    let first = admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly)?;
    let second = admit_selected_path("node", &root.join("bin"), ReviewMode::CachedOnly)
        .context("parallel tasks must share current reviewed runtime use")?;
    first.verify_before_execution()?;
    second.verify_before_execution()?;
    let versions = root.parent().context("Missing versions parent")?;
    assert!(super::super::common::try_lock_runtime_file(versions, ".mutation.lock").is_err());
    drop(first);
    assert!(
        super::super::common::try_lock_runtime_file(versions, ".mutation.lock").is_err(),
        "the second task still owns runtime use"
    );
    drop(second);
    let _mutation = super::super::common::try_lock_runtime_file(versions, ".mutation.lock")?;
    Ok(())
}

#[test]
fn cached_admission_never_contacts_provider_and_rejects_imported_js_changes() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    let source = Arc::new(CountingSource {
        calls: AtomicUsize::new(0),
    });
    let security = RuntimeSecurity::with_source(source.clone());
    let admission = security.installed("node", &root, ReviewMode::FreshAttended)?;
    let calls = source.calls.load(Ordering::SeqCst);
    security
        .installed("node", &root, ReviewMode::CachedOnly)?
        .verify(&root)?;
    assert_eq!(source.calls.load(Ordering::SeqCst), calls);
    fs::write(
        root.join("lib/node_modules/npm/lib/install.js"),
        b"changed imported npm implementation",
    )
    .expect("mutate imported npm implementation fixture");
    assert!(admission.verify(&root).is_err());
    assert!(
        security
            .installed("node", &root, ReviewMode::CachedOnly)
            .is_err()
    );
    assert_eq!(source.calls.load(Ordering::SeqCst), calls);
    Ok(())
}

#[test]
fn explicit_existing_selection_reuses_only_current_bound_admission() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    let source = Arc::new(CountingSource {
        calls: AtomicUsize::new(0),
    });
    let security = RuntimeSecurity::with_source(source.clone());
    security
        .installed("node", &root, ReviewMode::FreshAttended)?
        .verify(&root)?;
    let initial_calls = source.calls.load(Ordering::SeqCst);
    security
        .installed("node", &root, ReviewMode::FreshAttended)?
        .verify(&root)?;
    assert_eq!(
        source.calls.load(Ordering::SeqCst),
        initial_calls,
        "unchanged installation with fresh exact admission must not contact upstream again"
    );
    let mut record = load_cache(&root)?.context("Expected admission cache")?;
    let expired =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - MAX_AGE_SECONDS - 1)?;
    record.report.checked_at = expired;
    for receipt in &mut record.report.sources {
        receipt.checked_at = expired;
    }
    save_cache(&record)?;
    security
        .installed("node", &root, ReviewMode::FreshAttended)?
        .verify(&root)?;
    assert!(
        source.calls.load(Ordering::SeqCst) > initial_calls,
        "expired installation admission must refresh upstream evidence"
    );
    Ok(())
}

#[test]
fn cached_admission_rejects_expiry_and_another_destination() -> Result<()> {
    let (owner, root) = node_fixture()?;
    let admission =
        RuntimeSecurity::fixture().installed("node", &root, ReviewMode::FreshAttended)?;
    let other = owner.path().join("versions/node/24.22.4");
    fs::create_dir(&other)?;
    assert!(admission.verify(&other).is_err());
    let mut record = load_cache(&root)?.context("Expected admission cache")?;
    let expired =
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - MAX_AGE_SECONDS - 1)?;
    record.report.checked_at = expired;
    for source in &mut record.report.sources {
        source.checked_at = expired;
    }
    save_cache(&record)?;
    assert!(admit_installed("node", &root, ReviewMode::CachedOnly).is_err());
    Ok(())
}

#[test]
fn mismatched_or_incomplete_provider_evidence_is_unknown_and_preserves_findings() -> Result<()> {
    struct WrongVendor;
    impl RuntimeEvidenceSource for WrongVendor {
        fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
            let mut report: Envelope = serde_json::from_slice(&fixture_runtime_report(query)?)?;
            report.identity.vendor = "another-publisher".into();
            serde_json::to_vec(&report).map_err(Into::into)
        }
    }
    let (_owner, root) = node_fixture()?;
    let identity = read_identity(&root)?;
    let (query, _) = resolve_identity("node", "24.22.3", &root, identity.as_ref())?;
    let report = read_report(&WrongVendor, &query, None);
    assert_eq!(report.coverage, Coverage::Unknown);
    assert!(!report.gaps.is_empty());
    assert!(
        AdvisoryRiskReview::new_with_unknown(&assessments(&report)?, "controlled transaction")?
            .is_some()
    );
    let mut empty: Envelope = serde_json::from_slice(&fixture_runtime_report(&query)?)?;
    empty.sources.clear();
    assert!(validate_envelope(&empty, &query, jiff::Timestamp::now()).is_err());
    Ok(())
}

#[test]
fn receipt_refresh_keeps_semantic_content_but_changed_package_identity_does_not() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let path = owner.path().join(".omg-npm-advisory-review.json");
    let mut receipt = serde_json::json!({"schema_version":2,"reviewed_at":jiff::Timestamp::now().to_string(),"lock_sha256":"exact lock","runtime_content_sha256":"exact npm implementation"});
    write_metadata_fixture(&path, serde_json::to_vec(&receipt)?)?;
    let first = tree_digest(owner.path())?;
    receipt["reviewed_at"] = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 1)?
        .to_string()
        .into();
    write_metadata_fixture(&path, serde_json::to_vec(&receipt)?)?;
    assert_eq!(tree_digest(owner.path())?, first);
    receipt["lock_sha256"] = "different lock".into();
    write_metadata_fixture(&path, serde_json::to_vec(&receipt)?)?;
    assert_ne!(tree_digest(owner.path())?, first);
    Ok(())
}

#[test]
fn unversioned_system_path_is_rejected_before_provider_or_content_inventory() {
    let error = admit_selected_path("node", Path::new("/usr/bin"), ReviewMode::FreshAttended)
        .expect_err("system binaries have no managed vendor authority");
    assert!(format!("{error:#}").contains("System or unversioned runtime"));
}

#[test]
fn source_timestamps_do_not_change_semantic_unknown_review_identity() -> Result<()> {
    let (_owner, root) = node_fixture()?;
    let identity = read_identity(&root)?;
    let (query, _) = resolve_identity("node", "24.22.3", &root, identity.as_ref())?;
    let mut report: Envelope = serde_json::from_slice(&fixture_runtime_report(&query)?)?;
    report.coverage = Coverage::Partial;
    report.gaps = vec!["Exact component applicability is not established".into()];
    let first =
        AdvisoryRiskReview::new_with_unknown(&assessments(&report)?, "same bound transaction")?
            .context("Expected Unknown review")?;
    report.checked_at = jiff::Timestamp::from_second(report.checked_at.as_second() - 1)?;
    report.sources[0].checked_at = report.checked_at;
    let second =
        AdvisoryRiskReview::new_with_unknown(&assessments(&report)?, "same bound transaction")?
            .context("Expected Unknown review")?;
    assert_eq!(first.id(), second.id());
    report.gaps.push("Another source is missing".into());
    let changed =
        AdvisoryRiskReview::new_with_unknown(&assessments(&report)?, "same bound transaction")?
            .context("Expected Unknown review")?;
    assert_ne!(first.id(), changed.id());
    Ok(())
}

#[test]
fn repeated_stale_provider_failures_preserve_the_exact_unknown_review() {
    struct Frozen(Vec<u8>);
    impl RuntimeEvidenceSource for Frozen {
        fn read(&self, _: &RuntimeQuery) -> Result<Vec<u8>> {
            Ok(self.0.clone())
        }
    }
    let query = RuntimeQuery {
        runtime: "node".into(),
        vendor: "nodejs".into(),
        version: "24.22.3".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
    };
    let mut previous: Envelope = serde_json::from_slice(
        &fixture_runtime_report(&query).expect("controlled prior provider report"),
    )
    .expect("controlled prior report schema");
    previous.findings.push(Finding {
        id: "CVE-2026-7000".into(),
        summary: "Previously disclosed runtime finding".into(),
        applicability: FindingApplicability::Applicable,
        severity: None,
        urls: vec!["https://www.cve.org/CVERecord?id=CVE-2026-7000".into()],
    });
    let mut stale = previous.clone();
    stale.checked_at = jiff::Timestamp::from_second(1).expect("fixed stale evidence time");
    stale.sources[0].checked_at = stale.checked_at;
    let source = Frozen(serde_json::to_vec(&stale).expect("serialize unchanged stale response"));
    let first = read_report(&source, &query, Some(&previous));
    std::thread::sleep(std::time::Duration::from_millis(2));
    let second = read_report(&source, &query, Some(&first));
    assert_eq!(first.coverage, Coverage::Unknown);
    assert_eq!(second.coverage, Coverage::Unknown);
    assert_eq!(first.gaps, second.gaps);
    assert_eq!(second.findings[0].id, "CVE-2026-7000");
    let review = |report: &Envelope| {
        AdvisoryRiskReview::new_with_unknown(
            &assessments(report).expect("assess actual unavailable-provider envelope"),
            "same content, principal and transaction",
        )
        .expect("construct unavailable-provider review")
        .expect("Unknown evidence requires review")
    };
    let first_review = review(&first);
    let second_review = review(&second);
    assert_eq!(first_review.id(), second_review.id());
    let acceptance = first_review
        .accept(&format!("accept {}", first_review.id()))
        .expect("accept the exact disclosed Unknown decision");
    assert!(acceptance.matches(&second_review));
    let mut changed = second;
    changed
        .gaps
        .push("A genuinely different provider failure".into());
    assert!(!acceptance.matches(&review(&changed)));
    assert!(fresh(stale.checked_at, jiff::Timestamp::now()).is_err());
    let now = jiff::Timestamp::from_second(10).expect("fixed validation time");
    assert!(
        fresh(
            jiff::Timestamp::from_second(11).expect("future evidence"),
            now
        )
        .is_err()
    );
}

#[test]
fn legacy_vendor_metadata_recovers_exact_queries_but_never_publisher_authority() -> Result<()> {
    let owner = tempfile::tempdir()?;
    write_metadata_fixture(
        owner.path().join(".omg-toolchain.toml"),
        "release = \"1.93.1 (controlled build)\"\n",
    )
    .expect("legacy release metadata fixture setup failed");
    let (rust, gap) = resolve_identity("rust", "stable", owner.path(), None)?;
    assert_eq!(rust.version, "1.93.1");
    assert!(gap.is_some());
    write_metadata_fixture(owner.path().join("release"), "JAVA_VERSION=\"25.0.1\"\n")?;
    let (java, gap) = resolve_identity("java", "25", owner.path(), None)?;
    assert_eq!(java.version, "25.0.1");
    assert_eq!(java.vendor, "temurin");
    assert!(gap.is_some());
    fs::create_dir_all(owner.path().join("include/php/main"))?;
    write_metadata_fixture(
        owner.path().join("include/php/main/php.h"),
        "#define PHP_VERSION \"8.4.4\"\n",
    )
    .expect("legacy release metadata fixture setup failed");
    let (php, gap) = resolve_identity("php", "8.4", owner.path(), None)?;
    assert_eq!(php.version, "8.4.4");
    assert!(gap.is_some());
    assert!(
        RuntimeSecurity::fixture()
            .installed("php", owner.path(), ReviewMode::CachedOnly)
            .is_err()
    );
    Ok(())
}

#[test]
fn unresolved_legacy_and_unmapped_products_never_gain_exact_identity() {
    let owner = tempfile::tempdir().expect("owned unresolved runtime fixtures");
    for (runtime, requested) in [
        ("rust", "stable"),
        ("java", "25"),
        ("php", "8.4"),
        ("unsupported", "1.2.3"),
    ] {
        let (query, gap) = resolve_identity(runtime, requested, owner.path(), None)
            .expect("bounded legacy identity query");
        assert!(
            gap.is_some(),
            "unverified {runtime} must retain an explicit gap"
        );
        if runtime == "unsupported" {
            assert_eq!(query.vendor, "unmapped");
        }
    }
    write_metadata_fixture(
        owner.path().join(".omg-toolchain.toml"),
        "release = 'nightly'\n",
    )
    .expect("unresolved Rust release metadata");
    let (_, gap) = resolve_identity("rust", "stable", owner.path(), None)
        .expect("unresolved Rust metadata query");
    assert!(gap.unwrap().contains("Exact runtime identity"));
    write_metadata_fixture(owner.path().join("release"), "JAVA_VERSION=\"25\n")
        .expect("incomplete Java release metadata");
    let (_, gap) =
        resolve_identity("java", "25", owner.path(), None).expect("incomplete Java metadata query");
    assert!(gap.unwrap().contains("Exact runtime identity"));
    write_metadata_fixture(owner.path().join(".omg-toolchain.toml"), "invalid = [")
        .expect("malformed Rust metadata fixture");
    assert!(resolve_identity("rust", "stable", owner.path(), None).is_err());
}

#[test]
fn native_vendor_severity_levels_retain_bounded_advisory_meaning() {
    let (_owner, root) = node_fixture().expect("controlled severity fixture");
    let identity = read_identity(&root).expect("controlled publisher metadata");
    let (query, _) = resolve_identity("node", "24.22.3", &root, identity.as_ref())
        .expect("exact severity query");
    let mut report: Envelope =
        serde_json::from_slice(&fixture_runtime_report(&query).expect("controlled report"))
            .expect("valid report fixture");
    for (severity, expected) in [
        (Some("critical"), Some(AdvisorySeverity::Critical)),
        (Some("important"), Some(AdvisorySeverity::Important)),
        (Some("moderate"), Some(AdvisorySeverity::Moderate)),
        (Some("low"), Some(AdvisorySeverity::Low)),
        (None, None),
    ] {
        report.findings = vec![Finding {
            id: "CVE-2026-7001".into(),
            summary: "Controlled vendor disclosure".into(),
            applicability: FindingApplicability::Applicable,
            severity: severity.map(str::to_owned),
            urls: vec!["https://example.org/disclosure".into()],
        }];
        let assessed = assessments(&report).expect("evaluate controlled severity");
        assert_eq!(assessed[0].findings[0].advisory_severity, expected);
        assert_eq!(
            assessed[0].findings[0]
                .native_advisory
                .as_ref()
                .unwrap()
                .published_severity,
            severity.unwrap_or("unspecified")
        );
    }
    let mut second = report.findings[0].clone();
    second.id = "CVE-2026-6000".into();
    report.findings.push(second);
    let ordered = assessments(&report).expect("ordered native vendor findings");
    assert_eq!(ordered[0].findings.len(), 2);
    report.findings.reverse();
    let reordered = assessments(&report).expect("equivalent reordered vendor findings");
    assert_eq!(ordered[0].coverage, reordered[0].coverage);
}

#[test]
fn advisory_text_and_reference_boundaries_reject_unsafe_provider_values() {
    for value in ["", "too-long", "\n", "\u{1b}"] {
        assert!(text(value, 3).is_err());
    }
    assert!(text("safe", 4).is_ok());
    assert!(source_url("https://example.org/advisory").is_ok());
    for url in [
        "not a URL",
        "http://example.org/advisory",
        "https://127.0.0.1/private",
        "https://user:secret@example.org/advisory",
    ] {
        assert!(source_url(url).is_err(), "{url}");
    }
}

#[test]
fn malformed_current_policy_refuses_runtime_authority_digest() {
    let owner = tempfile::tempdir().expect("owned runtime policy fixture");
    let path = owner.path().join("policy.toml");
    fs::write(&path, b"invalid = [").expect("write malformed runtime policy fixture");
    // The production loader selects protected root configuration. Exercise
    // its actual file/parser phase using an explicit owned fixture instead.
    let invalid = SecurityPolicy::load_optional(&path).map_err(anyhow::Error::from);
    let error = loaded_policy_digest(invalid)
        .expect_err("malformed policy must never receive runtime authority or default fallback");
    assert!(matches!(
        error.downcast_ref::<crate::core::security::policy::PolicyError>(),
        Some(crate::core::security::policy::PolicyError::Parse { .. })
    ));
    let valid = SecurityPolicy::default();
    fs::write(
        &path,
        toml::to_string(&valid).expect("serialize valid private policy"),
    )
    .expect("write valid private policy");
    let loaded = SecurityPolicy::load_optional(&path).map_err(anyhow::Error::from);
    assert_eq!(
        loaded_policy_digest(loaded).expect("actual valid policy receives an authority digest"),
        hex::encode(Sha256::digest(
            serde_json::to_vec(&valid).expect("exact valid policy bytes")
        ))
    );
}

#[test]
fn swift_automatic_selection_binds_usr_bin_to_its_reviewed_root() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let root = owner.path().join("versions/swift/6.2.0");
    fs::create_dir_all(root.join("usr/bin"))?;
    fs::write(root.join("usr/bin/swift"), b"controlled compiler")?;
    fixture_prepare("swift", "6.2.0", &root, &root)?;
    let admission = require_selected_path("swift", &root.join("usr/bin"))?;
    admission.verify(&root)?;
    fs::write(root.join("usr/bin/swift"), b"unreviewed compiler")?;
    assert!(admission.verify_before_execution().is_err());
    assert!(admit_selected_path("swift", Path::new("bin"), ReviewMode::CachedOnly).is_err());
    Ok(())
}

#[test]
fn partial_vendor_reports_preserve_unknown_severity_and_reject_invalid_receipts() -> Result<()> {
    struct Report(Vec<u8>);
    impl RuntimeEvidenceSource for Report {
        fn read(&self, _: &RuntimeQuery) -> Result<Vec<u8>> {
            Ok(self.0.clone())
        }
    }
    let (_owner, root) = node_fixture()?;
    let identity = read_identity(&root)?;
    let (query, _) = resolve_identity("node", "24.22.3", &root, identity.as_ref())?;
    let mut report: Envelope = serde_json::from_slice(&fixture_runtime_report(&query)?)?;
    report.coverage = Coverage::Partial;
    report.gaps = vec!["Component applicability is incomplete".into()];
    report.findings.push(Finding {
        id: "CVE-2026-7000".into(),
        summary: "Vendor disclosure".into(),
        applicability: FindingApplicability::Possible,
        severity: Some("vendor-specific".into()),
        urls: vec!["https://example.org/advisory".into()],
    });
    validate_envelope(&report, &query, jiff::Timestamp::now())?;
    let evaluated = assessments(&report)?;
    assert!(!evaluated[0].coverage.is_assessed());
    assert_eq!(evaluated[0].findings[0].advisory_severity, None);
    assert_eq!(
        evaluated[0].findings[0]
            .native_advisory
            .as_ref()
            .unwrap()
            .published_severity,
        "vendor-specific"
    );
    assert!(
        AdvisoryRiskReview::new_with_unknown(&evaluated, "controlled partial transaction")?
            .is_some()
    );
    let mut optional = report.clone();
    optional.findings[0].severity = None;
    optional.sources[0].revision = None;
    validate_envelope(&optional, &query, jiff::Timestamp::now())
        .expect("optional provider severity and revision do not invent coverage");
    assert!(
        !assessments(&optional).expect("partial optional provider evidence")[0]
            .coverage
            .is_assessed()
    );
    for invalid_revision in ["", "bad\nrevision"] {
        let mut invalid = report.clone();
        invalid.sources[0].revision = Some(invalid_revision.into());
        let failed = read_report(
            &Report(serde_json::to_vec(&invalid)?),
            &query,
            Some(&report),
        );
        assert_eq!(failed.coverage, Coverage::Unknown);
        assert_eq!(failed.findings[0].id, "CVE-2026-7000");
        assert!(!failed.gaps.is_empty());
    }
    let mut invalid = report.clone();
    invalid.findings[0].severity = Some("bad\nseverity".into());
    assert_eq!(
        read_report(
            &Report(serde_json::to_vec(&invalid)?),
            &query,
            Some(&report)
        )
        .coverage,
        Coverage::Unknown
    );
    Ok(())
}

#[test]
fn changed_authority_types_and_special_runtime_files_fail_closed() -> Result<()> {
    use std::os::unix::fs::symlink;
    let (_owner, root) = node_fixture_with_owner(tempfile::tempdir_in("/var/tmp")?)?;
    let security = RuntimeSecurity::fixture();
    security.installed("node", &root, ReviewMode::FreshAttended)?;
    let identity = state_path(&root, "identity")?;
    fs::remove_file(&identity)?;
    symlink(root.join("bin/node"), &identity)?;
    assert!(
        format!(
            "{:#}",
            security
                .installed("node", &root, ReviewMode::CachedOnly)
                .unwrap_err()
        )
        .contains("Read runtime advisory metadata")
    );
    fs::remove_file(identity)?;
    fixture_install_identity("node", &root)?;
    let socket = std::os::unix::net::UnixListener::bind(root.join("unreviewed.sock"))?;
    assert!(
        format!(
            "{:#}",
            security
                .installed("node", &root, ReviewMode::CachedOnly)
                .unwrap_err()
        )
        .contains("special file")
    );
    drop(socket);
    Ok(())
}

#[test]
fn failed_rollback_cannot_publish_a_clean_authority() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let root = owner.path().join("24.22.3");
    fs::create_dir(&root)?;
    let transaction = PublisherTransaction::begin(&root)?;
    let identity = state_path(&root, "identity")?;
    fs::create_dir_all(&identity)?;
    drop(transaction);
    assert!(identity.is_dir());
    assert!(
        RuntimeSecurity::fixture()
            .installed("node", &root, ReviewMode::CachedOnly)
            .is_err()
    );
    Ok(())
}

#[test]
fn modern_java_release_build_metadata_is_checked_against_publisher_identity() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let root = owner.path().join("25.0.1+7");
    fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    write_metadata_fixture(root.join("release"), "JAVA_VERSION=\"25.0.1+7\"\n")?;
    fixture_install_identity("java", &root)?;
    validate_java_release(&root, &root)?;
    assert_eq!(read_identity(&root)?.unwrap().version, "25.0.1+7");
    write_metadata_fixture(root.join("release"), "JAVA_VERSION=\"25.0.2+7\"\n")?;
    assert!(validate_java_release(&root, &root).is_err());
    write_metadata_fixture(root.join("release"), "IMPLEMENTOR=\"Eclipse Adoptium\"\n")
        .expect("Java optional release metadata fixture");
    validate_java_release(&root, &root)
        .expect("optional release field does not replace publisher identity");
    assert_eq!(read_identity(&root)?.unwrap().version, "25.0.1+7");
    let invalid = owner.path().join("unresolved");
    fs::create_dir(&invalid)?;
    assert!(fixture_install_identity("node", &invalid).is_err());
    Ok(())
}

#[test]
fn java_security_patch_release_matches_exact_adoptium_tag() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let root = owner.path().join("21");
    fs::create_dir(&root)?;
    fixture_install_identity("java", &root)?;
    let version = "21.0.13+100000002.0.LTS";
    let tag = "jdk-21.0.13.1+2";
    record_exact_release(&root, version, tag, BTreeMap::new())?;
    write_metadata_fixture(root.join("release"), "JAVA_VERSION=\"21.0.13.1\"\n")?;
    validate_java_release(&root, &root)?;
    write_metadata_fixture(root.join("release"), "JAVA_VERSION=\"21.0.13\"\n")?;
    assert!(validate_java_release(&root, &root).is_err());
    Ok(())
}

#[tokio::test]
async fn runtime_http_status_truncation_and_size_errors_do_not_return_evidence() -> Result<()> {
    use std::io::{Read, Write};
    for (status, declared, body, accepted) in [
        (200, 2, vec![b'[', b']'], true),
        (503, 0, Vec::new(), false),
        (200, 10, b"short".to_vec(), false),
        (200, MAX_REPORT + 1, vec![b'x'; MAX_REPORT + 1], false),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener
                .accept()
                .expect("accept the owned HTTP probe client");
            let mut request = [0; 4096];
            let _ = stream
                .read(&mut request)
                .expect("read the owned HTTP fixture request");
            write!(
                    stream,
                    "HTTP/1.1 {status} Controlled\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
                ).expect("write the controlled HTTP fixture headers");
            stream
                .write_all(&body)
                .expect("write the controlled HTTP fixture body");
        });
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(format!("http://{address}"))
            .send()
            .await?;
        let result = runtime_response_bytes(response).await;
        assert_eq!(result.is_ok(), accepted);
        if status == 503 {
            assert!(format!("{:#}", result.as_ref().unwrap_err()).contains("HTTP 503"));
        }
        if declared > MAX_REPORT {
            assert!(format!("{:#}", result.as_ref().unwrap_err()).contains("exceeds its bound"));
        }
        if accepted {
            assert_eq!(result?, b"[]");
        }
        server.join().expect("owned HTTP fixture thread");
    }
    Ok(())
}

#[test]
fn failed_publisher_state_writes_preserve_previous_runtime_authority() -> Result<()> {
    const NAME: &str = "runtimes::security::tests::failed_publisher_state_writes_preserve_previous_runtime_authority";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    struct Restore {
        limit: Rlimit,
        signal: SigAction,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            setrlimit(Resource::Fsize, self.limit).expect("restore fixture file limit failed");
            // SAFETY: the saved handler belongs only to this isolated fixture process.
            #[expect(
                unsafe_code,
                reason = "restore the saved SIGXFSZ disposition in an isolated exact-test child"
            )]
            unsafe { sigaction(Signal::SIGXFSZ, &self.signal) }
                .expect("restore fixture signal failed");
        }
    }
    let (owner, root) = node_fixture()?;
    let security = RuntimeSecurity::fixture();
    security.installed("node", &root, ReviewMode::FreshAttended)?;
    let identity = state_path(&root, "identity")?;
    let previous = fs::read(&identity)?;
    let archive = owner.path().join("controlled-archive");
    fs::write(&archive, b"authenticated fixture archive")?;
    let limit = getrlimit(Resource::Fsize);
    let ignore = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
    // SAFETY: only this disposable child changes SIGXFSZ; Restore reinstates it before profile flush.
    #[expect(
        unsafe_code,
        reason = "isolated exact-test child needs EFBIG instead of process termination for real write failures"
    )]
    let signal = unsafe { sigaction(Signal::SIGXFSZ, &ignore) }?;
    let restore = Restore { limit, signal };
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(0),
            maximum: restore.limit.maximum,
        },
    )
    .context("set fixture resource limit")?;
    let download = record_download(
        "node",
        "24.22.3",
        &root,
        &archive,
        "https://nodejs.org/dist/controlled.tar.gz",
    );
    let manifest = record_manifest(
        "node",
        "24.22.3",
        &root,
        "https://nodejs.org/dist/manifest",
        b"controlled authenticated manifest",
    );
    // Restore both states before assertions, error reporting, or LLVM profile persistence.
    drop(restore);
    assert!(download.is_err());
    assert!(manifest.is_err());
    assert_eq!(
        fs::read(identity)?,
        previous,
        "failed atomic recording must not replace prior publisher bytes"
    );
    security
        .installed("node", &root, ReviewMode::CachedOnly)?
        .verify(&root)?;
    Ok(())
}
