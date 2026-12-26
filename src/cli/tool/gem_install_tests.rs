use super::*;
use crate::core::security::vulnerability::{VulnerabilityScanner, gem_admission_fixture};
use std::{fs, os::unix::fs::MetadataExt, path::Path, sync::Arc};

fn verdict(name: &str, rejected: bool) -> serde_json::Value {
    let mut result = serde_json::json!({
        "package":{"ecosystem":"RubyGems","name":name,"version":"1.0"},
        "source":{"mode":"local_index","evaluated_at":jiff::Timestamp::now()},
        "status":"no_match","policy_verdict":"allow","findings":[],"gaps":[]
    });
    if rejected {
        result["status"] = "matched".into();
        result["policy_verdict"] = "reject_malware".into();
        result["findings"] = serde_json::json!([{"id":"MAL-fixture","kind":"malware"}]);
    }
    result
}

fn response(rows: &[serde_json::Value]) -> String {
    serde_json::json!({"schema_version":2, "results":rows}).to_string()
}

fn prepare_mock_ruby_runtime(owner: &Path, tools: &Path) {
    let mock_ruby = owner.join("reviewed-ruby");
    fs::write(
        &mock_ruby,
        r#"#!/bin/sh
set -eu
case "$5" in
resolve)
  if [ "$6" = malformed ]; then printf garbage; exit 0; fi
  printf '[{"name":"%s","version":"1.0","platform":"x86_64-linux"},{"name":"dep","version":"1.0","platform":"ruby"}]' "$6" ;;
install)
  mkdir "$7/bin"; printf '#!/bin/sh\necho reviewed\n' > "$7/bin/fixture"; chmod 755 "$7/bin/fixture"
  printf '%s' "${OMG_GEM_HOST_MARKER:-isolated}" > "$7/host-env-marker" ;;
*) exit 21 ;;
esac
"#,
    )
    .expect("write controlled Ruby driver");
    super::super::tests::prepare_managed_registry_fixture(tools, "ruby", &[("ruby", &mock_ruby)]);
}

#[tokio::test]
async fn rejects_invalid_tool_and_gem_requests() {
    assert!(super::super::install("../invalid").await.is_err());
    assert!(super::super::install("gem:invalid").await.is_err());
}

#[test]
fn selected_runtime_handles_missing_and_invalid_versions_path() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let tools = owner.path().join("tools");
    let security = RuntimeSecurity::fixture();
    assert!(selected_runtime(&tools, &security)?.is_none());
    assert_eq!(
        ruby_command(None).ok(),
        crate::core::privilege::root_controlled_program_path("ruby").ok()
    );
    fs::write(owner.path().join("versions"), b"non-directory")?;
    assert!(selected_runtime(&tools, &security).is_err());
    Ok(())
}

#[tokio::test]
async fn gem_install_rejects_malformed_resolver_metadata() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let tools = owner.path().join("tools");
    let bin = owner.path().join("bin");
    prepare_mock_ruby_runtime(owner.path(), &tools);

    let (malformed, replies) =
        gem_admission_fixture(vec![response(&[verdict("malformed", false)])]).await?;
    let error = install_request(
        "malformed@1.0",
        (tools, bin),
        Arc::new(malformed),
        RuntimeSecurity::fixture(),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Invalid RubyGems resolution metadata")
    );
    replies.await??;
    Ok(())
}

#[tokio::test]
async fn gem_root_and_dependency_admission_precede_publication() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let tools = owner.path().join("tools");
    let bin = owner.path().join("bin");
    prepare_mock_ruby_runtime(owner.path(), &tools);

    let root = verdict("fixture", false);
    let clean_root = response(std::slice::from_ref(&root));
    let clean = response(&[root.clone(), verdict("dep", false)]);
    let blocked_dep = response(&[root, verdict("dep", true)]);
    let (scanner, server) = gem_admission_fixture(vec![
        response(&[verdict("fixture", true)]),
        clean_root.clone(),
        blocked_dep.clone(),
        clean_root.clone(),
        clean.clone(),
        clean.clone(),
        // Replacement passes resolution but loses admission after staging.
        clean_root,
        clean,
        blocked_dep,
    ])
    .await?;
    let source = Arc::new(scanner);
    let run = || {
        install_request(
            "fixture@1.0",
            (tools.clone(), bin.clone()),
            source.clone(),
            RuntimeSecurity::fixture(),
        )
    };
    for package in ["fixture", "dep"] {
        let error = run().await.unwrap_err().to_string();
        assert!(
            error.contains(&format!("{package}@1.0")) && error.contains("MAL-fixture"),
            "{error}"
        );
        assert!(!bin.join("fixture").exists() && !tools.join("gem/fixture").exists());
    }
    run().await?;
    let published = fs::metadata(bin.join("fixture"))?;
    let error = run().await.unwrap_err().to_string();
    assert!(
        error.contains("dep@1.0") && error.contains("MAL-fixture"),
        "{error}"
    );
    assert_eq!(fs::metadata(bin.join("fixture"))?.ino(), published.ino());
    server.await??;
    assert!(super::super::installed_tool_names_in(&tools)?.contains(&"fixture".to_string()));
    assert_eq!(
        std::process::Command::new(bin.join("fixture"))
            .output()?
            .stdout,
        b"reviewed\n"
    );
    Ok(())
}

#[test]
#[serial_test::serial]
fn gem_install_honors_host_env_consistently_with_security_receipt() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let tools = owner.path().join("tools");
    let bin = owner.path().join("bin");
    prepare_mock_ruby_runtime(owner.path(), &tools);

    let root = verdict("fixture", false);
    let clean_root = response(std::slice::from_ref(&root));
    let clean = response(&[root, verdict("dep", false)]);
    let rt = super::super::tests::current_thread_runtime();

    let run_case = |allow_host_env: Option<&str>| -> Result<(String, serde_json::Value)> {
        let (scanner, server) = rt.block_on(gem_admission_fixture(vec![
            clean_root.clone(),
            clean.clone(),
            clean.clone(),
        ]))?;
        temp_env::with_vars(
            [
                ("OMG_GEM_HOST_MARKER", Some("from-host")),
                ("OMG_TOOL_ALLOW_HOST_ENV", allow_host_env),
            ],
            || {
                rt.block_on(install_request(
                    "fixture@1.0",
                    (tools.clone(), bin.clone()),
                    Arc::new(scanner),
                    RuntimeSecurity::fixture(),
                ))
            },
        )?;
        rt.block_on(server)??;
        let marker = fs::read_to_string(tools.join("gem/fixture/host-env-marker"))?;
        let receipt: serde_json::Value = serde_json::from_slice(&fs::read(
            tools
                .join("gem/fixture")
                .join(super::super::SECURITY_RECEIPT_FILE),
        )?)?;
        Ok((marker, receipt))
    };

    let (isolated_marker, isolated_receipt) = run_case(None)?;
    assert_eq!(isolated_marker, "isolated");
    assert_eq!(isolated_receipt["source_policy"], "pinned-public");
    assert_eq!(
        isolated_receipt["protections"]["isolated_environment"],
        true
    );

    let (host_marker, host_receipt) = run_case(Some("gem:fixture@1.0"))?;
    assert_eq!(host_marker, "from-host");
    assert_eq!(host_receipt["source_policy"], "host-configured");
    assert_eq!(host_receipt["protections"]["isolated_environment"], false);
    Ok(())
}

#[test]
fn gem_review_detects_post_staging_tampering() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let prefix = dir.path().join("gem-fixture");
    fs::create_dir_all(prefix.join("bin"))?;
    fs::write(prefix.join("bin/fixture"), b"reviewed")?;
    let review = GemReview {
        digest: tool_artifacts::tree(&prefix)?,
        runtime: None,
    };
    review.verify(&prefix)?;
    fs::write(prefix.join("bin/fixture"), b"changed")?;
    assert!(review.verify(&prefix).is_err());
    Ok(())
}

#[tokio::test]
async fn osv_scanner_without_gem_endpoint_cannot_authorize_gems() {
    let missing =
        VulnerabilityScanner::with_osv_endpoint("http://127.0.0.1".into(), "RubyGems".into());
    assert!(
        missing
            .require_clean_gems(&[("fixture".into(), "1.0".into())])
            .await
            .is_err()
    );
}
