#![no_main]

//! Fuzz target for `omg_lib::core::security::policy::{SecurityPolicy, combined_license_expression}`.
//!
//! Exercises TOML policy deserialization (`#[serde(deny_unknown_fields)]` +
//! advisory repository validation) and SPDX 2.3/3.0 license expression parsing
//! and fail-closed allowlist evaluation.
//!
//! Citations:
//! - SPDX v2.3 Annex IV (SPDX License Expressions)
//! - SPDX v3.0 SimpleLicensing (`AdditionRef-`)
//! - CWE-863 (Incorrect Authorization)
//! - Rust Fuzz Book: https://rust-fuzz.github.io/book/

use libfuzzer_sys::fuzz_target;
use omg_lib::core::security::policy::{
    PolicyError, SecurityGrade, SecurityPolicy, combined_license_expression,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 32_768 {
        return;
    }
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };

    // 1. Policy TOML round-trip and repository bound invariant
    if let Ok(policy) = toml::from_str::<SecurityPolicy>(source) {
        assert!(
            policy.arch_advisory_repositories.len() <= 64,
            "advisory repository scope exceeded 64-entry bound"
        );
        let serialized = toml::to_string(&policy)
            .expect("invariant: parsed SecurityPolicy must be serializable");
        let reparsed = toml::from_str::<SecurityPolicy>(&serialized)
            .expect("invariant: serialized SecurityPolicy must be parseable");
        assert_eq!(policy, reparsed);
    }

    // 2. SPDX expression parsing & fail-closed allowlist evaluation
    let (allowlist_raw, license_expr) = source
        .split_once('\0')
        .or_else(|| source.split_once('\n'))
        .unwrap_or(("MIT,Apache-2.0", source));

    let allowed_licenses: Vec<String> = allowlist_raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .take(16)
        .map(str::to_owned)
        .collect();

    let policy = SecurityPolicy {
        allowed_licenses,
        ..SecurityPolicy::default()
    };

    let first = policy.check_package(
        "fuzz-pkg",
        false,
        Some(license_expr),
        SecurityGrade::Verified,
    );
    let second = policy.check_package(
        "fuzz-pkg",
        false,
        Some(license_expr),
        SecurityGrade::Verified,
    );
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "policy license evaluation must be deterministic"
    );

    if !policy.allowed_licenses.is_empty() {
        assert!(
            matches!(
                policy.check_package("fuzz-pkg", false, None, SecurityGrade::Verified),
                Err(PolicyError::LicenseUnknown { .. })
            ),
            "enforced allowlist must fail closed on missing license"
        );
    }

    let entries: Vec<&str> = license_expr.split(';').take(8).collect();
    let combined_first = combined_license_expression(entries.iter().copied());
    let combined_second = combined_license_expression(entries.iter().copied());
    assert_eq!(combined_first, combined_second);
    if let Some(combined) = combined_first.as_deref() {
        let _ = policy.check_package("fuzz-pkg", false, Some(combined), SecurityGrade::Verified);
    }
});
