use super::license::{
    LicenseAssessment, MAX_LICENSE_BYTES, MAX_LICENSE_NESTING, MAX_LICENSE_TOKENS, SpdxExpr,
    SpdxParser, spdx_tokenize,
};
use super::*;
use crate::core::security::vulnerability::VulnerabilityError;

#[test]
fn coverage17_fresh_public_assessment_requires_private_prepared_owner() {
    use crate::core::security::scan::AdvisoryProvenance;
    use crate::core::security::vulnerability::{PackageAssessment, PackageCoverage};
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
    let policy = SecurityPolicy {
        advisory_requirement: AdvisoryRequirement::FreshSnapshot,
        ..SecurityPolicy::default()
    };
    let assessment = PackageAssessment {
        package: SecurityPackage {
            name: "candidate".into(),
            version: "1-1".into(),
            origin: SecurityOrigin::DistributionPackage,
            advisory_source: None,
            architecture: None,
            description: String::new(),
            licenses: vec!["MIT".into()],
        },
        coverage: PackageCoverage::Assessed {
            provenance: AdvisoryProvenance::Osv {
                ecosystem: "Debian".into(),
            },
        },
        findings: Vec::new(),
    };
    assert!(matches!(
        policy.check_assessments(std::slice::from_ref(&assessment)),
        Err(PolicyError::PreparedAdmissionRequired)
    ));
    let mut arch_assessment = assessment;
    arch_assessment.package.origin = SecurityOrigin::ArchRepository {
        repository: "core".into(),
    };
    arch_assessment.coverage = PackageCoverage::Assessed {
        provenance: AdvisoryProvenance::ArchSnapshot {
            payload_sha256: "00".repeat(32),
            fetched_at: jiff::Timestamp::now(),
            checked_at: jiff::Timestamp::now(),
        },
    };
    assert!(matches!(
        policy.check_assessments(&[arch_assessment]),
        Err(PolicyError::PreparedAdmissionRequired)
    ));
    assert!(matches!(
        policy.check_assessments(&[]),
        Err(PolicyError::PreparedAdmissionRequired)
    ));
}

#[test]
fn advisory_modes_distinguish_missing_legacy_and_explicit_optional_policy() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("policy.toml");
    assert_eq!(
        SecurityPolicy::load_optional(&path)?.advisory_requirement,
        AdvisoryRequirement::Optional
    );
    let pure: SecurityPolicy = toml::from_str("")?;
    assert_eq!(
        pure,
        SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::Review,
            ..SecurityPolicy::default()
        }
    );
    let wire: SecurityPolicy = serde_json::from_str("{}")?;
    assert_eq!(wire, pure);
    fs::write(&path, "minimum_grade = 'Community'\n")?;
    assert_eq!(
        SecurityPolicy::load(&path)?.advisory_requirement,
        AdvisoryRequirement::Review
    );
    fs::write(&path, "advisory_requirement = 'optional'\n")?;
    assert_eq!(
        SecurityPolicy::load(&path)?.advisory_requirement,
        AdvisoryRequirement::Optional
    );
    fs::write(
        &path,
        "advisory_requirement = 'fresh_snapshot'\narch_advisory_repositories = ['core', 'extra']\n",
    )
    .expect("write the fresh advisory policy fixture");
    let policy = SecurityPolicy::load(&path)?;
    assert_eq!(
        policy.advisory_requirement,
        AdvisoryRequirement::FreshSnapshot
    );
    assert_eq!(
        policy.arch_advisory_repositories,
        BTreeSet::from(["core".into(), "extra".into()])
    );
    let inherited: SecurityPolicy = serde_json::from_slice(&serde_json::to_vec(&policy)?)?;
    assert_eq!(inherited, policy);
    assert!(
        serde_json::from_str::<SecurityPolicy>(
            r#"{"arch_advisory_repositories":["core/foreign"]}"#
        )
        .is_err()
    );
    for invalid in [
        "advisory_requirement = [",
        "advisory_requirement = 'unsupported'",
    ] {
        fs::write(&path, invalid)?;
        assert!(matches!(
            SecurityPolicy::load(&path),
            Err(PolicyError::Parse { path: reported, .. }) if reported == path.display().to_string()
        ));
    }
    fs::write(&path, "arch_advisory_repositories = ['core\nspoof']\n")?;
    assert!(SecurityPolicy::load(&path).is_err());
    fs::write(&path, "arch_advisory_repositories = ['core/foreign']\n")?;
    let invalid_scope = SecurityPolicy::load(&path).expect_err("invalid repository name");
    assert!(matches!(
        invalid_scope,
        PolicyError::Parse { path: reported, source }
            if reported == path.display().to_string()
                && source.to_string().contains("Invalid Arch advisory repository scope")
    ));
    let oversized = SecurityPolicy {
        arch_advisory_repositories: (0..65).map(|index| format!("repo{index}")).collect(),
        ..SecurityPolicy::default()
    };
    assert!(oversized.validate_advisory_scope().is_err());
    Ok(())
}

#[test]
fn unknown_coverage_is_separate_from_source_grade_and_possible_findings() -> anyhow::Result<()> {
    use super::super::vulnerability::{PackageAssessment, UnknownCoverage};
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
    let subject = SecurityPackage {
        name: "candidate".into(),
        version: "1-1".into(),
        architecture: Some("x86_64".into()),
        origin: SecurityOrigin::ArchRepository {
            repository: "core".into(),
        },
        advisory_source: None,
        description: String::new(),
        licenses: vec!["MIT".into()],
    };
    let mut assessment = PackageAssessment::unknown(subject, UnknownCoverage::NotRequested);
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    };
    policy.check_assessments(std::slice::from_ref(&assessment))?;
    let fresh = SecurityPolicy {
        advisory_requirement: AdvisoryRequirement::FreshSnapshot,
        ..policy.clone()
    };
    assert!(matches!(
        fresh.check_assessments(std::slice::from_ref(&assessment)),
        Err(PolicyError::PreparedAdmissionRequired)
    ));
    assessment
        .findings
        .push(crate::core::security::scan::Vulnerability {
            id: "AVG-fixture".into(),
            summary: "Potential tracker match".into(),
            score: None,
            advisory_severity: None,
            native_advisory: None,
            affected_installed: vec![crate::core::security::scan::InstalledIdentity::from(
                &assessment.package,
            )],
            applicability: crate::core::security::scan::FindingApplicability::Possible,
        });
    assert!(matches!(
        policy.check_assessments(std::slice::from_ref(&assessment)),
        Err(PolicyError::PotentialFinding { .. })
    ));
    assessment.findings[0].applicability =
        crate::core::security::scan::FindingApplicability::Applicable;
    assert!(matches!(
        policy.check_assessments(&[assessment]),
        Err(PolicyError::GradeTooLow {
            grade: SecurityGrade::Risk,
            ..
        })
    ));
    Ok(())
}

#[test]
fn disabling_aur_does_not_reclassify_local_archives_as_aur() -> anyhow::Result<()> {
    use super::super::vulnerability::{PackageAssessment, UnknownCoverage};
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
    let package = |origin| SecurityPackage {
        name: "fixture".into(),
        version: "1-1".into(),
        architecture: None,
        origin,
        advisory_source: None,
        description: String::new(),
        licenses: Vec::new(),
    };
    let policy = SecurityPolicy {
        allow_aur: false,
        ..SecurityPolicy::default()
    };
    policy.check_assessments(&[PackageAssessment::unknown(
        package(SecurityOrigin::LocalArchive),
        UnknownCoverage::NotRequested,
    )])?;
    assert!(matches!(
        policy.check_assessments(&[PackageAssessment::unknown(
            package(SecurityOrigin::AurArchive),
            UnknownCoverage::NotRequested
        )]),
        Err(PolicyError::AurDisabled { .. })
    ));
    Ok(())
}

#[cfg(feature = "arch")]
#[tokio::test]
async fn prepared_policy_consumes_one_real_arch_snapshot_for_scoped_and_unknown_subjects()
-> anyhow::Result<()> {
    use crate::core::security::vulnerability::{AssessmentUse, VulnerabilityScanner};
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let payload = r#"[{"name":"AVG-fixture","packages":["fixture"],"status":"Fixed","severity":"High","affected":"1-1","fixed":"2-1","issues":["CVE-2026-1234"],"type":"code execution"}]"#;
    let now = jiff::Timestamp::now().to_string();
    let body = serde_json::json!({
        "schema_version": 1,
        "source": "arch-security",
        "source_url": "https://security.archlinux.org/issues/all.json",
        "fetched_at": now,
        "checked_at": now,
        "complete": true,
        "payload_sha256": hex::encode(Sha256::digest(payload.as_bytes())),
        "payload_json": payload,
    })
    .to_string();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0_u8; 4096];
        let bytes = socket.read(&mut request).await?;
        anyhow::ensure!(
            std::str::from_utf8(&request[..bytes])?.starts_with("GET /v1/arch/advisories "),
            "unexpected fixture request"
        );
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        socket.write_all(body.as_bytes()).await?;
        Ok::<_, anyhow::Error>(())
    });
    let package = |origin| SecurityPackage {
        name: "fixture".into(),
        version: "1-1".into(),
        architecture: Some("x86_64".into()),
        origin,
        advisory_source: None,
        description: String::new(),
        licenses: vec!["MIT".into()],
    };
    let packages = [
        package(SecurityOrigin::ArchRepository {
            repository: "declared".into(),
        }),
        package(SecurityOrigin::AurArchive),
    ];
    let scanner =
        VulnerabilityScanner::with_arch_endpoint(format!("http://{address}/v1/arch/advisories"));
    let operation = scanner
        .assess_arch_operation(&packages, AssessmentUse::Admission)
        .await?;
    tokio::time::timeout(std::time::Duration::from_secs(2), server).await???;
    assert!(operation.assessments()[0].coverage.is_assessed());
    assert!(!operation.assessments()[1].coverage.is_assessed());
    operation.validate_now()?;
    let policy = SecurityPolicy {
        advisory_requirement: AdvisoryRequirement::Review,
        ..SecurityPolicy::default()
    };
    assert!(matches!(
        policy.check_assessments(&operation.assessments()[..1]),
        Err(PolicyError::GradeTooLow { .. })
    ));
    assert!(matches!(
        policy.check_assessments(&operation.assessments()[1..]),
        Err(PolicyError::PotentialFinding { .. })
    ));
    Ok(())
}

#[test]
fn license_assessment_preserves_unknown_operands_and_exception_review() {
    use LicenseClassification::{Copyleft, Permissive, StrongCopyleft, Unknown};
    for (expression, category, unresolved_review) in [
        ("MIT", Permissive, false),
        ("MIT OR Apache-2.0", Permissive, false),
        ("MIT AND LicenseRef-private", Permissive, true),
        ("LicenseRef-private OR MIT", Permissive, true),
        ("GPL2 AND LicenseRef-private", Copyleft, true),
        (
            "AGPL3 OR DocumentRef-x:LicenseRef-private",
            StrongCopyleft,
            true,
        ),
        ("MIT WITH Classpath-exception-2.0", Permissive, true),
        ("MIT WITH AGPL-3.0", Permissive, true),
        ("LicenseRef-private", Unknown, true),
        ("MIT AND", Unknown, true),
        ("", Unknown, true),
    ] {
        assert_eq!(
            assess_license_expression(expression),
            LicenseAssessment {
                category,
                unresolved_review
            },
            "{expression}"
        );
    }
    for expression in [
        "MIT ".repeat(1025),
        format!("{}MIT{}", "(".repeat(33), ")".repeat(33)),
    ] {
        assert_eq!(
            assess_license_expression(&expression),
            LicenseAssessment {
                category: Unknown,
                unresolved_review: true
            }
        );
    }
}

#[test]
fn legacy_security_rejects_optional_policy_defaults_and_conflicts_without_rewrites() {
    let dir = tempfile::TempDir::new().expect("isolated configuration");
    let config_path = dir.path().join("config.toml");
    let policy_path = dir.path().join("policy.toml");
    for config in [
        "[security]\nallow_aur = false\n",
        "[security]\nrequire_pgp = true\n",
        "[security]\nminimum_grade = 'verified'\n",
        "[security]\nallowed_licenses = ['MIT']\n",
        "[security]\nbanned_packages = ['curl']\n",
        "[security]\nminimum_grade = 'community'\n",
        "security = false\n",
        "[security]\nmisspelled_control = true\n",
    ] {
        fs::write(&config_path, config).expect("legacy configuration");
        for policy in [None, Some("allow_aur = true\n")] {
            if let Some(policy) = policy {
                fs::write(&policy_path, policy).expect("conflicting policy");
            }
            let error = SecurityPolicy::load_optional(&policy_path)
                .expect_err("legacy controls must fail closed");
            assert!(matches!(error, PolicyError::LegacySecurityConfig { .. }));
            let message = error.to_string();
            assert!(message.contains("Manually migrate"), "{message}");
            assert!(message.contains("policy.toml"), "{message}");
            assert_eq!(fs::read_to_string(&config_path).unwrap(), config);
            if let Some(policy) = policy {
                assert_eq!(fs::read_to_string(&policy_path).unwrap(), policy);
                fs::remove_file(&policy_path).expect("remove owned fixture policy");
            } else {
                assert!(!policy_path.exists());
            }
        }
    }
}

#[test]
fn empty_legacy_security_accepts_current_policy_and_absent_policy_defaults() {
    let dir = tempfile::TempDir::new().expect("isolated configuration");
    let path = dir.path().join("policy.toml");
    fs::write(dir.path().join("config.toml"), "[security]\n").unwrap();
    assert_eq!(
        SecurityPolicy::load_optional(&path).unwrap(),
        SecurityPolicy::default()
    );
    fs::write(&path, "minimum_grade = 'Verified'\nallow_aur = false\n").unwrap();
    let policy = SecurityPolicy::load_optional(&path).unwrap();
    assert_eq!(policy.minimum_grade, SecurityGrade::Verified);
    assert!(!policy.allow_aur);
}

#[test]
fn invalid_legacy_config_cannot_select_optional_policy_defaults() {
    let dir = tempfile::TempDir::new().expect("isolated configuration");
    fs::write(dir.path().join("config.toml"), "[security\n").unwrap();
    assert!(matches!(
        SecurityPolicy::load_optional(dir.path().join("policy.toml")),
        Err(PolicyError::Parse { .. })
    ));
}

#[test]
fn separate_license_entries_preserve_all_obligations_and_group_alternatives() {
    let policy = SecurityPolicy {
        allowed_licenses: vec!["MIT".into()],
        ..SecurityPolicy::default()
    };
    let licenses = combined_license_expression(["MIT", "GPL-3.0"]);
    assert!(
        policy
            .check_source(
                "multi",
                &SecurityOrigin::DistributionPackage,
                licenses.as_deref()
            )
            .is_err()
    );
    let alternatives = combined_license_expression(["MIT OR Apache-2.0", "GPL-3.0"]);
    assert!(
        policy
            .check_source(
                "multi",
                &SecurityOrigin::DistributionPackage,
                alternatives.as_deref()
            )
            .is_err()
    );
    let allowed = combined_license_expression(["MIT"]);
    assert!(
        policy
            .check_source(
                "single",
                &SecurityOrigin::DistributionPackage,
                allowed.as_deref()
            )
            .is_ok()
    );
    assert!(combined_license_expression(std::iter::empty()).is_none());
}

#[test]
fn combined_licenses_require_independently_balanced_groups() {
    assert!(combined_license_expression(["(MIT", "GPL-3.0)"]).is_none());
    assert!(combined_license_expression(["MIT) OR (Apache-2.0", "GPL-3.0"]).is_none());
    assert_eq!(
        combined_license_expression(["(MIT OR Apache-2.0)", "GPL-3.0"]).as_deref(),
        Some("((MIT OR Apache-2.0)) AND (GPL-3.0)")
    );
}

#[test]
fn advisory_family_aliases_have_exact_case_and_one_plus_boundaries() {
    use LicenseClassification::{Copyleft, Permissive, Proprietary, StrongCopyleft, Unknown};
    let families = [
        (
            StrongCopyleft,
            vec![
                "AGPL",
                "AGPL1",
                "AGPL3",
                "AGPL-1.0",
                "AGPL-1.0-only",
                "AGPL-1.0-or-later",
                "AGPL-3.0",
                "AGPL-3.0-only",
                "AGPL-3.0-or-later",
            ],
        ),
        (
            Copyleft,
            vec![
                "GPL",
                "GPL1",
                "GPL2",
                "GPL3",
                "LGPL",
                "LGPL2",
                "LGPL3",
                "LGPL2.1",
                "GPL-1.0",
                "GPL-1.0-only",
                "GPL-1.0-or-later",
                "GPL-2.0",
                "GPL-2.0-only",
                "GPL-2.0-or-later",
                "GPL-3.0",
                "GPL-3.0-only",
                "GPL-3.0-or-later",
                "LGPL-2.0",
                "LGPL-2.0-only",
                "LGPL-2.0-or-later",
                "LGPL-2.1",
                "LGPL-2.1-only",
                "LGPL-2.1-or-later",
                "LGPL-3.0",
                "LGPL-3.0-only",
                "LGPL-3.0-or-later",
                "MPL",
                "MPL-1.0",
                "MPL-1.1",
                "MPL-2.0",
                "MPL-2.0-no-copyleft-exception",
            ],
        ),
        (
            Permissive,
            vec![
                "MIT",
                "MIT-0",
                "ISC",
                "Unlicense",
                "CC0",
                "CC0-1.0",
                "0BSD",
                "BSD",
                "BSD-2-Clause",
                "BSD-3-Clause",
                "BSD-4-Clause",
                "Apache",
                "Apache-1.0",
                "Apache-1.1",
                "Apache-2.0",
            ],
        ),
        (Proprietary, vec!["Proprietary", "Commercial"]),
    ];
    for (category, identifiers) in families {
        for id in identifiers {
            for spelling in [
                id.to_owned(),
                id.to_ascii_lowercase(),
                id.to_ascii_uppercase(),
            ] {
                assert_eq!(
                    classify_license_expression(&spelling),
                    category,
                    "{spelling}"
                );
                assert_eq!(
                    classify_license_expression(&format!("{spelling}+")),
                    category
                );
                assert_eq!(
                    classify_license_expression(&format!("{spelling}++")),
                    Unknown
                );
                assert_eq!(
                    classify_license_expression(&format!("{spelling}-custom")),
                    Unknown
                );
            }
        }
    }
    for id in [
        "LicenseRef-GPL",
        "LicenseRef-Proprietary",
        "Apache-custom",
        "BSD-custom",
        "GPL4",
        "AGPL2",
        "LGPL2.0",
        "SSPL-1.0",
        "BUSL-1.1",
        "Elastic-2.0",
    ] {
        assert_eq!(classify_license_expression(id), Unknown, "{id}");
    }
}

#[test]
fn advisory_unknown_references_and_exception_operands_do_not_invent_families() {
    use LicenseClassification::{Copyleft, Permissive, StrongCopyleft, Unknown};
    assert_eq!(classify_license_expression("MIT WITH AGPL-3.0"), Permissive);
    // SPDX v2.3 Annex IV forbids LicenseRef- as a WITH exception; SPDX v3.0
    // SimpleLicensing permits AdditionRef-.
    assert_eq!(
        classify_license_expression("GPL2 WITH LicenseRef-exception"),
        Unknown
    );
    assert_eq!(
        classify_license_expression("GPL2 WITH AdditionRef-exception"),
        Copyleft
    );
    assert_eq!(
        classify_license_expression("DocumentRef-x:LicenseRef-GPL"),
        Unknown
    );
    let allowed = &["MIT".to_owned()];
    for reference in ["LicenseRef-private", "DocumentRef-x.1:LicenseRef-private"] {
        assert!(license_matches_allowlist(
            reference,
            &[reference.to_owned()]
        ));
        assert!(!license_matches_allowlist(
            reference,
            &[format!("{reference}+")]
        ));
        for operator in ["AND", "OR"] {
            assert_eq!(
                classify_license_expression(&format!("{reference} {operator} GPL2")),
                Copyleft
            );
            assert_eq!(
                classify_license_expression(&format!("MIT {operator} {reference}")),
                Permissive
            );
            assert_eq!(
                classify_license_expression(&format!("{reference} {operator} AGPL3+")),
                StrongCopyleft
            );
        }
        assert!(!license_matches_allowlist(
            &format!("MIT AND {reference}"),
            allowed
        ));
        assert!(license_matches_allowlist(
            &format!("MIT OR {reference}"),
            allowed
        ));
    }
    // Fail closed on unallowlisted WITH exceptions and juxtaposed cumulative obligations (CWE-863).
    assert!(!license_matches_allowlist("MIT WITH AGPL-3.0", allowed));
    assert!(!license_matches_allowlist("MIT GPL2", allowed));
}

#[test]
fn expression_lexical_admission_rejects_unsupported_punctuation() {
    for expression in [
        "MIT!",
        "MIT & GPL2",
        "MIT, GPL2",
        "MIT/GPL2",
        "MIT:GPL2",
        "LicenseRef- OR MIT",
        "LicenseRef-custom+ OR MIT",
        "DocumentRef- OR MIT",
        "DocumentRef-x OR MIT",
        "DocumentRef-:LicenseRef-x OR MIT",
        "DocumentRef-x:LicenseRef- OR MIT",
        "DocumentRef-x:LicenseRef-y:z OR MIT",
        "MIT++",
        "M+IT",
        "MIT++ OR MIT",
        "M+IT OR MIT",
        "+ OR MIT",
        "MIT OR",
        "MIT WITH",
        "MIT WITH OR GPL2",
        "((MIT)",
        "MIT)",
        "MÃT",
    ] {
        assert_eq!(
            classify_license_expression(expression),
            LicenseClassification::Unknown,
            "{expression}"
        );
        assert!(
            !license_matches_allowlist(expression, &["MIT".into(), "GPL2".into()]),
            "{expression}"
        );
    }
}

#[test]
fn expression_parser_refuses_stationary_and_backward_cursors() {
    let mut parser = SpdxParser {
        tokens: spdx_tokenize("MIT Apache-2.0").expect("valid tokens"),
        pos: 1,
    };
    assert!(parser.require_progress(0).is_some());
    assert!(parser.require_progress(1).is_none());
    assert!(parser.require_progress(2).is_none());
    parser.pos = 0;
    assert!(parser.require_progress(0).is_none());
    assert!(parser.require_progress(usize::MAX).is_none());
}

#[test]
fn expression_parser_consumes_every_implicit_and_operand() {
    let expression = SpdxParser::parse_expression("MIT Apache-2.0 BSD-3-Clause")
        .expect("every identifier must be consumed");
    assert_eq!(
        expression,
        SpdxExpr::And(
            Box::new(SpdxExpr::And(
                Box::new(SpdxExpr::Id("mit".into())),
                Box::new(SpdxExpr::Id("apache-2.0".into()))
            )),
            Box::new(SpdxExpr::Id("bsd-3-clause".into()))
        )
    );
}

#[test]
fn expression_admission_bounds_grouped_flat_and_malformed_cleanup() {
    let allowed = &["MIT".to_owned()];
    let at_bytes = format!("MIT{}", " ".repeat(MAX_LICENSE_BYTES - 3));
    let at_tokens = vec!["MIT"; MAX_LICENSE_TOKENS].join(" ");
    let at_nesting = format!(
        "{}MIT{}",
        "(".repeat(MAX_LICENSE_NESTING),
        ")".repeat(MAX_LICENSE_NESTING)
    );
    for expression in [&at_bytes, &at_tokens, &at_nesting] {
        assert_eq!(
            classify_license_expression(expression),
            LicenseClassification::Permissive
        );
        assert!(license_matches_allowlist(expression, allowed));
    }
    let huge_flat = vec!["MIT"; 100_000].join(" OR ");
    let huge_grouped = format!("{}MIT{}", "(".repeat(100_000), ")".repeat(100_000));
    for expression in [
        format!("{at_bytes} "),
        format!("{at_tokens} MIT"),
        format!("({at_nesting})"),
        format!("{at_tokens} AND"),
        huge_flat,
        huge_grouped,
    ] {
        assert_eq!(
            classify_license_expression(&expression),
            LicenseClassification::Unknown
        );
        assert!(!license_matches_allowlist(&expression, allowed));
    }
    // Parsing can fail after constructing a bounded partial flat tree.
    let malformed = format!("{} AND", vec!["MIT"; 127].join(" AND "));
    assert!(!license_matches_allowlist(&malformed, allowed));
    assert!(combined_license_expression([at_bytes.as_str()]).is_none());
}

#[test]
fn test_grade_ordering() {
    assert!(SecurityGrade::Locked > SecurityGrade::Verified);
    assert!(SecurityGrade::Verified > SecurityGrade::Community);
    assert!(SecurityGrade::Community > SecurityGrade::Risk);
}

#[test]
fn arch_repository_origin_uses_exact_declared_coordinates_and_preserves_unknown() {
    let policy = SecurityPolicy {
        arch_advisory_repositories: ["core".to_owned()].into(),
        ..SecurityPolicy::default()
    };
    for (repository, expected) in [
        ("", SecurityOrigin::Unknown),
        (
            "core",
            SecurityOrigin::ArchRepository {
                repository: "core".into(),
            },
        ),
        (
            "Core",
            SecurityOrigin::OtherRepository {
                repository: "Core".into(),
            },
        ),
        (
            "extra",
            SecurityOrigin::OtherRepository {
                repository: "extra".into(),
            },
        ),
    ] {
        assert_eq!(policy.arch_repository_origin(repository), expected);
    }
    let invalid_empty_scope = SecurityPolicy {
        arch_advisory_repositories: [String::new()].into(),
        ..SecurityPolicy::default()
    };
    assert_eq!(
        invalid_empty_scope.arch_repository_origin(""),
        SecurityOrigin::Unknown
    );
    assert!(invalid_empty_scope.validate_advisory_scope().is_err());
}

#[test]
fn source_policy_assigns_verified_grade_only_to_official_packages() {
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    };
    for origin in [
        SecurityOrigin::ArchRepository {
            repository: "core".into(),
        },
        SecurityOrigin::DistributionPackage,
    ] {
        assert!(policy.check_source("system", &origin, None).is_ok());
    }
    for origin in [
        SecurityOrigin::OtherRepository {
            repository: "fixture".into(),
        },
        SecurityOrigin::AurArchive,
        SecurityOrigin::LocalArchive,
        SecurityOrigin::NpmRegistry,
        SecurityOrigin::RuntimeVendor {
            runtime: "node".into(),
            vendor: "nodejs".into(),
        },
        SecurityOrigin::Unknown,
    ] {
        assert!(matches!(
            policy.check_source("community", &origin, None),
            Err(PolicyError::GradeTooLow {
                grade: SecurityGrade::Community,
                minimum: SecurityGrade::Verified,
                ..
            })
        ));
    }
}

#[test]
fn test_policy_check_grade() {
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    };

    // Verified is allowed
    assert!(
        policy
            .check_package("test", false, None, SecurityGrade::Verified)
            .is_ok()
    );

    // Locked is allowed
    assert!(
        policy
            .check_package("test", false, None, SecurityGrade::Locked)
            .is_ok()
    );

    // Community is blocked
    let err = policy
        .check_package("test", true, None, SecurityGrade::Community)
        .expect_err("Community is below Verified");
    assert!(
        matches!(err, PolicyError::GradeTooLow { .. }),
        "grade failures must be typed, got: {err}"
    );
}

#[test]
fn optional_policy_rejects_non_file_errors_for_policy_and_legacy_config() {
    // Only an absent optional file permits defaults. A directory or
    // oversized file must preserve its read error and path.
    for filename in ["policy.toml", "config.toml"] {
        for oversized in [false, true] {
            let temp = tempfile::tempdir().expect("optional policy fixture");
            let invalid = temp.path().join(filename);
            if oversized {
                fs::write(&invalid, vec![b' '; MAX_POLICY_BYTES as usize + 1])
                    .expect("oversized optional file");
            } else {
                fs::create_dir(&invalid).expect("non-file optional path");
            }
            let error = SecurityPolicy::load_optional(temp.path().join("policy.toml"))
                .expect_err("non-file errors must not select permissive defaults");
            assert!(
                matches!(error, PolicyError::Read { ref path, ref source }
                    if path == &invalid.display().to_string()
                        && source.kind() != io::ErrorKind::NotFound),
                "filename={filename}, oversized={oversized}, error={error}"
            );
        }
    }
}

#[test]
fn license_display_tokens_preserve_identifiers_without_expression_operators() {
    // SPDX Annex D defines identifiers, +, grouping, AND/OR/WITH and
    // case-insensitive license identifiers. This is the display filter's
    // bounded token oracle, not validation of an entire SPDX expression.
    // https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/
    assert_eq!(
        spdx_license_tokens("MIT AND (Apache-2.0 OR GPL-2.0+ WITH Classpath-exception-2.0)"),
        ["mit", "apache-2.0", "gpl-2.0+", "classpath-exception-2.0"]
    );
    assert_eq!(
        spdx_license_tokens("mIt\tOr\nApAcHe-2.0"),
        ["mit", "apache-2.0"]
    );
    for empty in ["", " \t\n()", "AND OR WITH", "and or with", "ðŸ’¥"] {
        assert!(spdx_license_tokens(empty).is_empty(), "{empty:?}");
    }
}

#[test]
fn load_optional_uses_defaults_when_policy_is_missing() {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let policy = SecurityPolicy::load_optional(temp.path().join("policy.toml"))
        .expect("missing policy should use defaults");
    assert_eq!(policy.minimum_grade, SecurityGrade::Community);
    assert!(policy.allow_aur);
}

#[test]
fn load_optional_rejects_unsupported_security_fields_without_rewriting() {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let path = temp.path().join("policy.toml");
    for (field, value) in [
        ("max_cve_severity", "7.0"),
        ("require_sbom", "true"),
        ("verify_slsa", "true"),
        ("trusted_maintainers", "[\"maintainer\"]"),
        ("allow_ar", "false"),
    ] {
        let input = format!("allow_aur = false\n{field} = {value}\n");
        fs::write(&path, &input).expect("write policy");
        let error = SecurityPolicy::load_optional(&path)
            .expect_err("unsupported security options must not be silently ignored");
        let PolicyError::Parse { source, .. } = error else {
            panic!("unknown security fields must produce a parse error");
        };
        assert!(source.to_string().contains("unknown field"));
        assert!(source.to_string().contains(field));
        assert_eq!(
            fs::read_to_string(&path).expect("read original policy"),
            input
        );
    }
}

#[test]
fn supported_policy_roundtrips_through_file_and_elevation_payload() {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let path = temp.path().join("policy.toml");
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        allow_aur: false,
        require_pgp: true,
        allowed_licenses: vec!["MIT".to_string()],
        banned_packages: vec!["banned".to_string()],
        ..SecurityPolicy::default()
    };
    fs::write(&path, toml::to_string(&policy).expect("serialize policy")).expect("write policy");
    assert_eq!(
        SecurityPolicy::load_optional(&path).expect("load policy"),
        policy
    );
    let payload = serde_json::to_vec(&policy).expect("serialize elevation policy");
    assert_eq!(
        serde_json::from_slice::<SecurityPolicy>(&payload).expect("read elevation policy"),
        policy
    );
    assert!(serde_json::from_str::<SecurityPolicy>(r#"{"verify_slsa":true}"#).is_err());
}

#[test]
fn load_optional_rejects_corrupt_policy() {
    let temp = tempfile::TempDir::new().expect("temp dir");
    let path = temp.path().join("policy.toml");
    fs::write(&path, "minimum_grade = [").expect("write corrupt policy");
    let error = SecurityPolicy::load_optional(&path).expect_err("corrupt policy must fail");
    assert!(
        error
            .to_string()
            .contains("Failed to parse security policy")
    );
}

#[cfg(unix)]
#[test]
fn policy_loader_rejects_symlinks_fifos_and_oversized_files() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("policy fixture");
    let valid = temp.path().join("valid.toml");
    fs::write(&valid, "allow_aur = false\n").expect("write valid policy");
    assert!(
        !SecurityPolicy::load(&valid)
            .expect("regular policy")
            .allow_aur
    );

    let linked = temp.path().join("linked.toml");
    symlink(&valid, &linked).expect("create policy symlink");
    assert!(matches!(
        SecurityPolicy::load(&linked),
        Err(PolicyError::Read { .. })
    ));

    let fifo = temp.path().join("fifo.toml");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).expect("create policy FIFO");
    assert!(matches!(
        SecurityPolicy::load(&fifo),
        Err(PolicyError::Read { .. })
    ));

    let oversized = temp.path().join("oversized.toml");
    fs::write(&oversized, vec![b' '; MAX_POLICY_BYTES as usize + 1])
        .expect("write oversized policy");
    assert!(matches!(
        SecurityPolicy::load(&oversized),
        Err(PolicyError::Read { .. })
    ));
}

fn assessed_package(
    name: &str,
    origin: crate::package_managers::types::SecurityOrigin,
    license: &str,
) -> super::super::vulnerability::PackageAssessment {
    super::super::vulnerability::PackageAssessment {
        package: crate::package_managers::types::SecurityPackage {
            name: name.into(),
            version: "1.0.0".into(),
            architecture: None,
            advisory_source: None,
            origin,
            description: String::new(),
            licenses: vec![license.into()],
        },
        coverage: super::super::vulnerability::PackageCoverage::Assessed {
            provenance: crate::core::security::scan::AdvisoryProvenance::Osv {
                ecosystem: "fixture".into(),
            },
        },
        findings: Vec::new(),
    }
}

fn update_service(
    policy: SecurityPolicy,
    source: std::sync::Arc<dyn super::super::vulnerability::VulnerabilitySource>,
) -> anyhow::Result<crate::core::packages::PackageService> {
    let backend = std::sync::Arc::new(crate::core::testing::TestPackageManager::new());
    backend.set_updates(vec![crate::package_managers::types::UpdateInfo {
        architecture: None,
        name: "candidate".into(),
        old_version: "0.9".into(),
        new_version: "1.0.0".into(),
        repo: "distribution".into(),
    }]);
    crate::core::packages::PackageService::builder(backend)
        .policy(policy)
        .vulnerability_source(source)
        .without_history()
        .build()
}

struct FailingVulns;

impl super::super::vulnerability::VulnerabilitySource for FailingVulns {
    fn assess_packages<'a>(
        &'a self,
        _packages: &'a [crate::package_managers::types::SecurityPackage],
        _use_case: super::super::vulnerability::AssessmentUse,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        Vec<super::super::vulnerability::PackageAssessment>,
                        VulnerabilityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async {
            Err(VulnerabilityError::Unavailable {
                reason: "osv unavailable".into(),
            })
        })
    }
}

#[test]
fn assessments_check_dependencies_and_actual_licenses() {
    use crate::package_managers::types::SecurityOrigin;
    let mut policy = SecurityPolicy {
        allowed_licenses: vec!["MIT".to_owned()],
        ..SecurityPolicy::default()
    };
    let package =
        |name, license| assessed_package(name, SecurityOrigin::DistributionPackage, license);
    policy
        .check_assessments(&[package("app", "MIT"), package("dependency", "MIT")])
        .unwrap();
    policy.banned_packages.push("dependency".to_owned());
    assert!(matches!(
        policy.check_assessments(&[package("app", "MIT"), package("dependency", "MIT")]),
        Err(PolicyError::Banned { name }) if name == "dependency"
    ));
    policy.banned_packages.clear();
    assert!(
        policy
            .check_assessments(&[package("app", "GPL-3.0")])
            .is_err()
    );
}

#[test]
fn known_findings_remain_risky_without_a_numeric_score() {
    use crate::package_managers::types::SecurityOrigin;
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    };
    for score in [None, Some("0"), Some("9.8")] {
        for origin in [
            SecurityOrigin::AurArchive,
            SecurityOrigin::DistributionPackage,
        ] {
            let mut assessment = assessed_package("candidate", origin.clone(), "MIT");
            assessment
                .findings
                .push(crate::core::security::scan::Vulnerability {
                    id: "fixture-advisory".into(),
                    summary: "Known vulnerable candidate".into(),
                    score: score.map(str::to_owned),
                    advisory_severity: None,
                    native_advisory: None,
                    affected_installed: vec![crate::core::security::scan::InstalledIdentity::from(
                        &assessment.package,
                    )],
                    applicability: crate::core::security::scan::FindingApplicability::Applicable,
                });
            let expected = if origin == SecurityOrigin::AurArchive {
                SecurityGrade::Community
            } else {
                SecurityGrade::Risk
            };
            assert!(
                matches!(
                    policy.check_assessments(std::slice::from_ref(&assessment)),
                    Err(PolicyError::GradeTooLow { grade, .. }) if grade == expected
                ),
                "score={score:?}, origin={origin:?}"
            );
            let source_permitted = SecurityPolicy {
                minimum_grade: SecurityGrade::Community,
                ..policy.clone()
            };
            let refusal = source_permitted
                .check_assessments(&[assessment])
                .expect_err("a known finding must be refused even from a permitted source");
            let expected_refusal = PolicyError::GradeTooLow {
                name: "candidate".into(),
                grade: SecurityGrade::Risk,
                minimum: SecurityGrade::Community,
            };
            let actual = (std::mem::discriminant(&refusal), refusal.to_string());
            let expected = (
                std::mem::discriminant(&expected_refusal),
                expected_refusal.to_string(),
            );
            assert_eq!(actual, expected, "score={score:?}, origin={origin:?}");
        }
    }
}

#[test]
fn official_packages_are_verified_not_locked_by_name() {
    use crate::package_managers::types::SecurityOrigin;
    let package = assessed_package("glibc", SecurityOrigin::DistributionPackage, "MIT");
    assert_eq!(
        SecurityPolicy::source_grade(&package.package.origin),
        SecurityGrade::Verified,
        "package names must not mint a Locked SLSA grade"
    );
}

#[test]
fn aur_packages_are_community() {
    use crate::package_managers::types::SecurityOrigin;
    let package = assessed_package("yay", SecurityOrigin::AurArchive, "MIT");
    assert_eq!(
        SecurityPolicy::source_grade(&package.package.origin),
        SecurityGrade::Community
    );
}

#[tokio::test]
async fn unavailable_vuln_source_fails_closed() {
    let policy = SecurityPolicy {
        advisory_requirement: AdvisoryRequirement::Review,
        ..SecurityPolicy::default()
    };
    let service = update_service(policy, std::sync::Arc::new(FailingVulns))
        .expect("build unavailable-source fixture");
    let error = service
        .update()
        .await
        .expect_err("missing evidence must not look like a clean package");
    let error = error
        .downcast::<VulnerabilityError>()
        .expect("service must preserve the vulnerability error type");
    assert!(
        matches!(
            error,
            VulnerabilityError::Unavailable { ref reason } if reason == "osv unavailable"
        ),
        "scanner error must be preserved, got: {error}"
    );
}

#[test]
fn require_pgp_rejects_unsigned_packages() {
    let policy = SecurityPolicy {
        require_pgp: true,
        ..SecurityPolicy::default()
    };
    let err = policy
        .check_package("yay", true, Some("MIT"), SecurityGrade::Community)
        .expect_err("AUR community packages are unsigned");
    assert!(
        matches!(err, PolicyError::PgpRequired { .. }),
        "require_pgp must be a typed unsigned-package error, got: {err}"
    );
    assert!(
        policy
            .check_package("vim", false, Some("MIT"), SecurityGrade::Verified)
            .is_ok()
    );
}

#[test]
fn allowed_license_matches_spdx_tokens_not_substrings() {
    let policy = SecurityPolicy {
        allowed_licenses: vec!["MIT".to_string()],
        ..SecurityPolicy::default()
    };
    let err = policy
        .check_package("foo", false, Some("LIMITED"), SecurityGrade::Verified)
        .expect_err("LIMITED must not match MIT");
    assert!(
        matches!(err, PolicyError::LicenseNotAllowed { .. }),
        "allowlist mismatches must be typed, got: {err}"
    );
    assert!(
        policy
            .check_package(
                "foo",
                false,
                Some("MIT OR Apache-2.0"),
                SecurityGrade::Verified
            )
            .is_ok()
    );
}

#[test]
fn compound_spdx_and_requires_all_operands_allowed() {
    let mit_only = SecurityPolicy {
        allowed_licenses: vec!["MIT".to_string()],
        ..SecurityPolicy::default()
    };
    // One allowed token must not satisfy an AND expression.
    let err = mit_only
        .check_package(
            "foo",
            false,
            Some("MIT AND GPL-3.0"),
            SecurityGrade::Verified,
        )
        .expect_err("AND requires every operand to be allowed");
    assert!(
        matches!(err, PolicyError::LicenseNotAllowed { .. }),
        "AND violations must be typed, got: {err}"
    );

    let both = SecurityPolicy {
        allowed_licenses: vec!["MIT".to_string(), "GPL-3.0".to_string()],
        ..SecurityPolicy::default()
    };
    assert!(
        both.check_package(
            "foo",
            false,
            Some("MIT AND GPL-3.0"),
            SecurityGrade::Verified
        )
        .is_ok()
    );
}

#[test]
fn spdx_expression_precedence_is_enforced() {
    let mit = &["MIT".to_string()];
    let mit_apache = &["MIT".to_string(), "Apache-2.0".to_string()];

    // OR-any semantics are preserved; MIT in allowlist does NOT satisfy MIT+ (CWE-863).
    assert!(license_matches_allowlist("GPL-3.0 OR MIT", mit));
    assert!(license_matches_allowlist("GPL-3.0 OR MIT", mit_apache));
    assert!(!license_matches_allowlist("MIT+ OR GPL-3.0", mit));
    assert!(license_matches_allowlist(
        "MIT+ OR GPL-3.0",
        &["MIT+".to_string()]
    ));
    assert!(license_matches_allowlist("MIT", &["MIT+".to_string()]));

    // AND requires every operand, even inside groupings.
    assert!(!license_matches_allowlist("MIT AND GPL-3.0", mit));
    assert!(!license_matches_allowlist(
        "(GPL-3.0 OR MIT) AND Apache-2.0",
        mit
    ));
    assert!(license_matches_allowlist(
        "(GPL-3.0 OR MIT) AND Apache-2.0",
        mit_apache
    ));

    // WITH exceptions require the exact `id WITH exception` pair in the allowlist.
    let gpl = &["GPL-2.0".to_string()];
    assert!(!license_matches_allowlist(
        "GPL-2.0 WITH Classpath-exception-2.0",
        gpl
    ));
    assert!(license_matches_allowlist(
        "GPL-2.0 WITH Classpath-exception-2.0",
        &["GPL-2.0 WITH Classpath-exception-2.0".to_string()]
    ));

    // Malformed expressions fail closed instead of matching loosely.
    assert!(!license_matches_allowlist("MIT AND", mit));
    assert!(!license_matches_allowlist("(MIT", mit));
    assert!(!license_matches_allowlist("MIT)", mit));
    assert!(!license_matches_allowlist("MIT OR OR Apache-2.0", mit));
    assert!(!license_matches_allowlist("MIT WITH", mit));
}

#[test]
#[serial_test::serial]
fn forged_elevation_policy_handoff_is_rejected() {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::policy::tests::forged_elevation_policy_handoff_is_rejected",
    ) {
        return;
    }
    let temp = tempfile::TempDir::new().expect("temp dir");
    temp_env::with_var("OMG_CONFIG_DIR", Some(temp.path()), || {
        let strict = SecurityPolicy {
            require_pgp: true,
            allow_aur: false,
            minimum_grade: SecurityGrade::Verified,
            ..SecurityPolicy::default()
        };

        // No trusted policy file: only the built-in default may cross sudo.
        assert!(validate_inherited_policy(&SecurityPolicy::default()).is_ok());
        assert!(
            validate_inherited_policy(&strict)
                .err()
                .is_some_and(|error| error.to_string().contains("forgeable policy handoff")),
            "a forged permissive handoff must not replace the trusted policy"
        );

        // With a trusted policy file, only its exact content is accepted.
        fs::write(
            temp.path().join("policy.toml"),
            toml::to_string(&strict).expect("serialize policy"),
        )
        .expect("write policy");
        assert!(validate_inherited_policy(&strict).is_ok());
        assert!(validate_inherited_policy(&SecurityPolicy::default()).is_err());

        // A weakened variant of the same policy is rejected byte-for-byte.
        let weakened = SecurityPolicy {
            allow_aur: true,
            ..strict
        };
        assert!(validate_inherited_policy(&weakened).is_err());
    });
}

#[test]
fn policy_handoff_preserves_absence_explicit_policy_and_refusals() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test(
        "core::security::policy::tests::policy_handoff_preserves_absence_explicit_policy_and_refusals",
    ) {
        return Ok(());
    }
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::policy::tests::policy_handoff_preserves_absence_explicit_policy_and_refusals",
    ) {
        return Ok(());
    }
    assert!(
        !crate::core::privilege::is_root(),
        "fixture must be unprivileged"
    );
    let directory = tempfile::tempdir()?;
    temp_env::with_var(
        "OMG_CONFIG_DIR",
        Some(directory.path()),
        || -> anyhow::Result<()> {
            assert_eq!(policy_handoff()?, None, "an absent policy needs no handoff");
            let policy = SecurityPolicy {
                minimum_grade: SecurityGrade::Verified,
                allow_aur: false,
                require_pgp: true,
                allowed_licenses: vec!["MIT".into()],
                banned_packages: vec!["blocked-fixture-package".into()],
                ..SecurityPolicy::default()
            };
            let file = directory.path().join("policy.toml");
            fs::write(&file, toml::to_string(&policy)?)?;
            let handoff = policy_handoff()?.expect("explicit policy must be handed off");
            let encoded = handoff
                .strip_prefix(POLICY_MARKER)
                .expect("bounded policy marker");
            let decoded: SecurityPolicy = serde_json::from_slice(&hex::decode(encoded)?)?;
            assert_eq!(decoded, policy, "every explicit policy field must survive");

            fs::write(&file, "require_pgp = 'not-a-boolean'")?;
            assert!(
                policy_handoff().is_err(),
                "malformed explicit policy must fail closed"
            );

            let oversized = SecurityPolicy {
                banned_packages: vec!["x".repeat(32769)],
                ..policy
            };
            fs::write(&file, toml::to_string(&oversized)?)?;
            let error = policy_handoff().expect_err("oversized handoff must refuse");
            assert!(
                error
                    .to_string()
                    .contains("Security policy exceeds elevation handoff limit")
            );
            Ok(())
        },
    )
}

#[test]
fn current_policy_refuses_changes_after_handoff() -> anyhow::Result<()> {
    const TEST: &str =
        "core::security::policy::tests::current_policy_refuses_changes_after_handoff";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }

    assert!(!crate::core::privilege::is_root());
    let directory = tempfile::tempdir()?;
    temp_env::with_var("OMG_CONFIG_DIR", Some(directory.path()), || {
        let inherited = SecurityPolicy {
            allow_aur: false,
            ..SecurityPolicy::default()
        };
        let file = directory.path().join("policy.toml");
        fs::write(&file, toml::to_string(&inherited)?)?;
        validate_inherited_policy(&inherited)?;
        INHERITED_POLICY
            .set(inherited.clone())
            .expect("isolated handoff fixture");
        assert_eq!(SecurityPolicy::load_current()?, inherited);

        let updated = SecurityPolicy {
            allow_aur: true,
            ..inherited
        };
        let changed = toml::to_string(&updated)?;
        fs::write(&file, &changed)?;
        let error = SecurityPolicy::load_current().expect_err("changed policy must refuse");
        assert_eq!(
            error.to_string(),
            "Security policy changed after elevation; retry the operation"
        );
        assert_eq!(fs::read_to_string(&file)?, changed);
        Ok(())
    })
}

#[test]
fn policy_file_accepts_exact_byte_limit_and_refuses_larger_files() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("policy.toml");
    let allowed = "x".repeat(1_048_576);
    fs::write(&file, &allowed)?;
    assert_eq!(
        read_policy_file(&file)?,
        allowed,
        "exactly 1 MiB must be retained"
    );
    for extra in [1, 2] {
        fs::write(&file, "x".repeat(1_048_576 + extra))?;
        let error = read_policy_file(&file).expect_err("larger policy must refuse");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds 1 MiB limit"));
    }
    Ok(())
}

#[test]
fn default_policy_and_unprivileged_handoff_refusal_are_preserved() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test(
        "core::security::policy::tests::default_policy_and_unprivileged_handoff_refusal_are_preserved",
    ) {
        return Ok(());
    }
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::policy::tests::default_policy_and_unprivileged_handoff_refusal_are_preserved",
    ) {
        return Ok(());
    }
    assert!(
        !crate::core::privilege::is_root(),
        "fixture must be unprivileged"
    );
    let policy: SecurityPolicy = toml::from_str("advisory_requirement = 'optional'")?;
    assert_eq!(
        policy,
        SecurityPolicy::default(),
        "omitted fields retain defaults"
    );
    assert_eq!(policy.advisory_requirement, AdvisoryRequirement::Optional);
    assert!(policy.allow_aur, "the default allows AUR");
    let argument = format!(
        "{POLICY_MARKER}{}",
        hex::encode(serde_json::to_vec(&policy)?)
    );
    let error = inherit_policy(&argument).expect_err("unprivileged handoff must refuse");
    assert!(
        error
            .to_string()
            .contains("Only an elevated child can inherit policy")
    );
    Ok(())
}

#[test]
fn missing_policy_diagnostic_is_emitted_once_per_process() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test(
        "core::security::policy::tests::missing_policy_diagnostic_is_emitted_once_per_process",
    ) {
        return Ok(());
    }
    #[derive(Clone)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("diagnostic capture")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || Capture(writer.clone()))
        .finish();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("policy.toml");
    tracing::subscriber::with_default(subscriber, || -> anyhow::Result<()> {
        assert_eq!(
            SecurityPolicy::load_optional(&path)?,
            SecurityPolicy::default()
        );
        let first = captured.lock().expect("diagnostic capture").clone();
        let text = std::str::from_utf8(&first)?;
        assert_eq!(
            text.matches("No policy file; using permissive built-in default (AUR allowed)")
                .count(),
            1
        );
        for _ in 0..2 {
            assert_eq!(
                SecurityPolicy::load_optional(&path)?,
                SecurityPolicy::default()
            );
        }
        assert_eq!(
            *captured.lock().expect("diagnostic capture"),
            first,
            "repeated missing policy checks must not repeat diagnostics"
        );
        assert!(!path.exists());
        Ok(())
    })
}

#[test]
fn mutation_combined_license_exact_size() {
    let single = "x".repeat(4094);
    assert_eq!(
        combined_license_expression([single.as_str()]),
        Some(format!("({single})"))
    );
    assert!(combined_license_expression([format!("{single}x").as_str()]).is_none());
    let second = "x".repeat(4084);
    assert_eq!(
        combined_license_expression(["MIT", second.as_str()]),
        Some(format!("(MIT) AND ({second})"))
    );
    assert!(combined_license_expression(["MIT", format!("{second}x").as_str()]).is_none());
}

#[test]
fn mutation_prepared_entry_points_preserve_explicit_policy() -> anyhow::Result<()> {
    const NAME: &str =
        "core::security::policy::tests::mutation_prepared_entry_points_preserve_explicit_policy";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    assert!(!crate::core::privilege::is_root());
    let directory = tempfile::tempdir()?;
    temp_env::with_var(
        "OMG_CONFIG_DIR",
        Some(directory.path()),
        || -> anyhow::Result<()> {
            require_native_plan_support("fixture-backend")?;
            SecurityPolicy::load_default()?.check_assessments(&[])?;
            let path = directory.path().join("policy.toml");
            let policy = SecurityPolicy {
                banned_packages: vec!["blocked-dependency".into()],
                ..SecurityPolicy::default()
            };
            let bytes = toml::to_string(&policy)?;
            fs::write(&path, &bytes)?;
            let error = require_native_plan_support("fixture-backend")
                .expect_err("explicit policy requires prepared-plan support");
            assert!(
                error
                    .to_string()
                    .contains("fixture-backend cannot enforce an explicit OMG policy")
            );
            let loaded = SecurityPolicy::load_default()?;
            let error = loaded
                .check_assessments(&[assessed_package(
                    "blocked-dependency",
                    crate::package_managers::types::SecurityOrigin::DistributionPackage,
                    "MIT",
                )])
                .expect_err("resolved banned dependencies must be refused by the loaded policy");
            assert!(matches!(error, PolicyError::Banned { name } if name == "blocked-dependency"));
            assert_eq!(fs::read_to_string(&path)?, bytes);
            fs::write(&path, "require_pgp = 'invalid'")?;
            assert!(require_native_plan_support("fixture-backend").is_err());
            assert!(SecurityPolicy::load_default().is_err());
            assert_eq!(fs::read_to_string(&path)?, "require_pgp = 'invalid'");
            Ok(())
        },
    )
}

#[tokio::test]
async fn mutation_prepared_grade_preserves_official_identity() -> anyhow::Result<()> {
    use crate::package_managers::types::SecurityOrigin;
    let policy = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    };
    policy.check_assessments(&[assessed_package(
        "candidate",
        SecurityOrigin::DistributionPackage,
        "MIT",
    )])?;
    let error = policy
        .check_assessments(&[assessed_package(
            "candidate",
            SecurityOrigin::AurArchive,
            "MIT",
        )])
        .expect_err("community identity cannot become official");
    assert!(matches!(
        error,
        PolicyError::GradeTooLow {
            grade: SecurityGrade::Community,
            ..
        }
    ));
    let service = update_service(
        SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::Review,
            ..policy
        },
        std::sync::Arc::new(FailingVulns),
    )
    .expect("construct the fake package-service fixture");
    let error = service
        .update()
        .await
        .expect_err("review must preserve unavailable evidence");
    assert!(
        matches!(error.downcast_ref::<VulnerabilityError>(), Some(VulnerabilityError::Unavailable { reason }) if reason == "osv unavailable")
    );
    Ok(())
}

#[cfg(debug_assertions)]
#[test]
fn prepared_transaction_requires_advisory_evidence_for_explicit_policy() -> anyhow::Result<()> {
    const NAME: &str = "core::security::policy::tests::prepared_transaction_requires_advisory_evidence_for_explicit_policy";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    assert!(!crate::core::privilege::is_root());
    let directory = tempfile::tempdir()?;
    let data_dir = directory.path().join("data");
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
            ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
        ],
        || -> anyhow::Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let offline = update_service(
                SecurityPolicy::load_default()?,
                std::sync::Arc::new(FailingVulns),
            )
            .expect("construct the fake offline package-service fixture");
            runtime.block_on(offline.update())?;
            let path = directory.path().join("policy.toml");
            let mut legacy = toml::Value::try_from(SecurityPolicy::default())?;
            legacy
                .as_table_mut()
                .expect("policy table")
                .remove("advisory_requirement");
            let bytes = toml::to_string(&legacy)?;
            fs::write(&path, &bytes)?;
            let loaded = SecurityPolicy::load_default()?;
            assert_eq!(loaded.advisory_requirement, AdvisoryRequirement::Review);
            let service = update_service(loaded, std::sync::Arc::new(FailingVulns))
                .expect("construct the fake policy-enforcing package-service fixture");
            let error = runtime.block_on(service.update()).expect_err("explicit policy requires available advisory evidence even when all legacy fields have their default values");
            assert!(
                matches!(error.downcast_ref::<VulnerabilityError>(), Some(VulnerabilityError::Unavailable { reason }) if reason == "osv unavailable")
            );
            assert_eq!(fs::read_to_string(&path)?, bytes);
            Ok(())
        },
    )
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn explicit_policy_exists_and_handoff_fail_closed_on_dangling_symlink() {
    const NAME: &str = "core::security::policy::tests::explicit_policy_exists_and_handoff_fail_closed_on_dangling_symlink";
    if crate::core::testing::run_isolated_test(NAME)
        || crate::config::Settings::rerun_test_unprivileged(NAME)
    {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dangling = dir.path().join("policy.toml");
    std::os::unix::fs::symlink(dir.path().join("missing.toml"), &dangling)
        .expect("create dangling symlink");
    temp_env::with_var("OMG_CONFIG_DIR", Some(dir.path()), || {
        assert!(
            explicit_policy_exists(),
            "dangling policy.toml symlink must not look absent"
        );
        let err = policy_handoff().expect_err("policy_handoff must fail closed on symlink");
        assert!(
            err.to_string().contains("Failed to read security policy"),
            "unexpected error: {err:#}"
        );
    });
}

#[test]
fn oversized_multibyte_utf8_policy_reports_size_limit_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("policy.toml");
    // Place a 4-byte UTF-8 character straddling the 1 MiB boundary so take(1 MiB + 1)
    // would slice mid-codepoint if read_to_string were called before the size check.
    let mut bytes = vec![b'#'; (MAX_POLICY_BYTES as usize) - 1];
    bytes.extend_from_slice("🦀".as_bytes());
    fs::write(&path, bytes).expect("write oversized policy");
    let err = SecurityPolicy::load(&path).expect_err("oversized policy must be rejected");
    let PolicyError::Read { source, .. } = err else {
        panic!("expected PolicyError::Read, got {err:?}");
    };
    assert!(
        source.to_string().contains("exceeds 1 MiB limit"),
        "expected size limit error, got: {source}"
    );
}

#[test]
fn policy_errors_sanitize_terminal_control_sequences() {
    let hostile_name = "pkg\x1b]0;spoof\x07\u{202e}evil";
    let hostile_license = "GPL-3.0\x1b[31m\nfake";

    let grade_err = SecurityPolicy {
        minimum_grade: SecurityGrade::Verified,
        ..SecurityPolicy::default()
    }
    .check_package(hostile_name, false, None, SecurityGrade::Community)
    .expect_err("grade below minimum");
    assert!(matches!(grade_err, PolicyError::GradeTooLow { .. }));

    let banned_err = SecurityPolicy {
        banned_packages: vec![hostile_name.to_owned()],
        ..SecurityPolicy::default()
    }
    .check_package(hostile_name, false, None, SecurityGrade::Verified)
    .expect_err("banned package");
    assert!(matches!(banned_err, PolicyError::Banned { .. }));

    let aur_err = SecurityPolicy {
        allow_aur: false,
        ..SecurityPolicy::default()
    }
    .check_package(hostile_name, true, None, SecurityGrade::Verified)
    .expect_err("aur disabled");
    assert!(matches!(aur_err, PolicyError::AurDisabled { .. }));

    let pgp_err = SecurityPolicy {
        require_pgp: true,
        ..SecurityPolicy::default()
    }
    .check_package(hostile_name, false, None, SecurityGrade::Community)
    .expect_err("pgp required");
    assert!(matches!(pgp_err, PolicyError::PgpRequired { .. }));

    let license_policy = SecurityPolicy {
        allowed_licenses: vec!["MIT".to_owned()],
        ..SecurityPolicy::default()
    };
    let license_err = license_policy
        .check_package(
            hostile_name,
            false,
            Some(hostile_license),
            SecurityGrade::Verified,
        )
        .expect_err("license not allowed");
    assert!(matches!(license_err, PolicyError::LicenseNotAllowed { .. }));

    let unknown_lic_err = license_policy
        .check_package(hostile_name, false, None, SecurityGrade::Verified)
        .expect_err("license unknown");
    assert!(matches!(
        unknown_lic_err,
        PolicyError::LicenseUnknown { .. }
    ));

    for error in [
        grade_err,
        banned_err,
        aur_err,
        pgp_err,
        license_err,
        unknown_lic_err,
    ] {
        let rendered = error.to_string();
        assert!(!rendered.contains('\x1b'), "ESC leaked: {rendered:?}");
        assert!(!rendered.contains('\x07'), "BEL leaked: {rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "bidi leaked: {rendered:?}");
        assert!(!rendered.contains('\n'), "newline leaked: {rendered:?}");
    }
}

#[test]
fn spdx_fail_closed_with_juxtaposition_plus_and_addition_ref() {
    let mit_only = &["MIT".to_owned()];

    // WITH exceptions fail closed unless the exact pair is allowlisted (SPDX v2.3 Annex IV, CWE-863).
    assert!(!license_matches_allowlist(
        "MIT WITH Custom-Exception",
        mit_only
    ));
    assert!(!license_matches_allowlist(
        "MIT WITH Classpath-exception-2.0",
        mit_only
    ));
    assert!(license_matches_allowlist(
        "MIT WITH Classpath-exception-2.0",
        &["mit with classpath-exception-2.0".to_owned()]
    ));
    // LicenseRef- is invalid on the RHS of WITH per SPDX v2.3 Annex IV.
    assert!(!license_matches_allowlist(
        "MIT WITH LicenseRef-custom",
        &["MIT WITH LicenseRef-custom".to_owned()]
    ));

    // Juxtaposition fails closed as AND (cumulative obligations).
    assert!(!license_matches_allowlist("MIT GPL2", mit_only));
    assert!(license_matches_allowlist(
        "MIT GPL2",
        &["MIT".to_owned(), "GPL2".to_owned()]
    ));

    // MIT does not satisfy MIT+ (unreviewed future versions), while MIT+ satisfies MIT and MIT+.
    assert!(!license_matches_allowlist("MIT+", mit_only));
    assert!(license_matches_allowlist("MIT+", &["MIT+".to_owned()]));
    assert!(license_matches_allowlist("MIT", &["MIT+".to_owned()]));
    assert!(!license_matches_allowlist(
        "MIT+ WITH Classpath-exception-2.0",
        &["MIT WITH Classpath-exception-2.0".to_owned()]
    ));
    assert!(license_matches_allowlist(
        "MIT WITH Classpath-exception-2.0",
        &["MIT+ WITH Classpath-exception-2.0".to_owned()]
    ));

    // SPDX v3.0 SimpleLicensing AdditionRef- support.
    assert!(license_matches_allowlist(
        "MIT WITH AdditionRef-custom-1.0",
        &["MIT WITH AdditionRef-custom-1.0".to_owned()]
    ));
    assert!(!license_matches_allowlist(
        "MIT WITH AdditionRef-custom-1.0",
        mit_only
    ));
    assert!(license_matches_allowlist(
        "AdditionRef-custom-1.0",
        &["AdditionRef-custom-1.0".to_owned()]
    ));
    assert!(!license_matches_allowlist(
        "AdditionRef-",
        &["AdditionRef-".to_owned()]
    ));
    assert!(!license_matches_allowlist(
        "AdditionRef-custom+",
        &["AdditionRef-custom+".to_owned()]
    ));
}
