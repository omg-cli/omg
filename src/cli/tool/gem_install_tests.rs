use super::*;
use crate::core::security::vulnerability::{VulnerabilityScanner, gem_admission_fixture};
use std::{fs, os::unix::fs::MetadataExt, sync::Arc};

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

#[tokio::test]
async fn gem_root_and_dependency_admission_precede_publication() -> Result<()> {
    let owner = tempfile::tempdir()?;
    let tools = owner.path().join("tools");
    let bin = owner.path().join("bin");
    let security = RuntimeSecurity::fixture();
    assert!(super::super::install("../invalid").await.is_err());
    assert!(super::super::install("gem:invalid").await.is_err());
    assert!(selected_runtime(&tools, &security)?.is_none());
    assert_eq!(
        ruby_command(None).ok(),
        crate::core::privilege::root_controlled_program_path("ruby").ok()
    );
    fs::write(owner.path().join("versions"), b"non-directory")?;
    assert!(selected_runtime(&tools, &security).is_err());
    fs::remove_file(owner.path().join("versions"))?;
    let mock_ruby = owner.path().join("reviewed-ruby");
    fs::write(
        &mock_ruby,
        r#"#!/bin/sh
set -eu
case "$5" in
resolve)
  if [ "$6" = malformed ]; then printf garbage; exit 0; fi
  printf '[{"name":"%s","version":"1.0","platform":"x86_64-linux"},{"name":"dep","version":"1.0","platform":"ruby"}]' "$6" ;;
install)
  mkdir "$7/bin"; printf '#!/bin/sh\necho reviewed\n' > "$7/bin/fixture"; chmod 755 "$7/bin/fixture" ;;
*) exit 21 ;;
esac
"#,
    ).expect("write controlled Ruby driver");
    super::super::tests::prepare_managed_registry_fixture(&tools, "ruby", &[("ruby", &mock_ruby)]);
    let (malformed, replies) =
        gem_admission_fixture(vec![response(&[verdict("malformed", false)])]).await?;
    let error = install_request(
        "malformed@1.0",
        (tools.clone(), bin.clone()),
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
    let prefix = tools.join("gem/fixture");
    let review = GemReview {
        digest: tool_artifacts::tree(&prefix)?,
        runtime: None,
    };
    review.verify(&prefix)?;
    fs::write(prefix.join("bin/fixture"), b"changed")?;
    assert!(review.verify(&prefix).is_err());
    let missing =
        VulnerabilityScanner::with_osv_endpoint("http://127.0.0.1".into(), "RubyGems".into());
    assert!(
        missing
            .require_clean_gems(&[("fixture".into(), "1.0".into())])
            .await
            .is_err()
    );
    Ok(())
}
