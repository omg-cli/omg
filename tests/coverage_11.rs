//! Contract tests for `src/core/license.rs` (cov-11).
//!
//! Pins dashboard-identity storage, JWT fail-closed verification, and the
//! feature catalog. CLI features are not gated on an account.

pub mod common;

use common::*;
use omg_lib::core::license::{
    StoredLicense, Tier, current_tier, get_machine_id, load_license, remove_license, save_license,
    status,
};

// ══════════════════════════════════════════════════════════════════════════
// Pure contracts: tier metadata and parsing
// ══════════════════════════════════════════════════════════════════════════

const ALL_TIERS: [Tier; 4] = [Tier::Free, Tier::Pro, Tier::Team, Tier::Enterprise];

/// Contract: `Tier::as_str()` round-trips through `Tier::parse`, parsing is
/// case-insensitive, and unknown input is rejected (never coerced).
#[test]
fn tier_names_round_trip_and_unknown_input_is_rejected() {
    for tier in ALL_TIERS {
        assert_eq!(
            Tier::parse(tier.as_str()),
            Some(tier),
            "parse({:?}) must recover the tier",
            tier.as_str()
        );
        // Case-insensitive parsing.
        let upper = tier.as_str().to_uppercase();
        assert_eq!(
            Tier::parse(&upper),
            Some(tier),
            "parse must be case-insensitive for {upper:?}"
        );
    }

    // Display names the cause ("unknown account plan label").
    assert_eq!(Tier::parse("premium"), None);
    assert_eq!(Tier::parse(""), None);
    let err = "premium".parse::<Tier>().expect_err("unknown tier");
    assert_eq!(err.to_string(), "unknown account plan label");
}

/// Contract: machine fingerprint is stable within a process, exactly 16
/// lowercase hex characters (truncated SHA-256).
#[test]
fn machine_id_is_stable_sixteen_lowercase_hex() {
    let first = get_machine_id();
    let second = get_machine_id();
    assert_eq!(first, second, "machine id must be stable within a process");
    assert_eq!(
        first.len(),
        16,
        "machine id must be 16 chars, got {}",
        first.len()
    );
    assert!(
        first
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "machine id must be lowercase hex, got {first:?}"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// Stateful contracts: persistence, gating, offline validation
// (each isolates its own OMG_DATA_DIR and runs #[serial])
// ══════════════════════════════════════════════════════════════════════════

fn sample_license(key: &str, tier: &str, token: Option<&str>) -> StoredLicense {
    StoredLicense {
        key: key.to_string(),
        tier: tier.to_string(),
        features: vec!["sbom".to_string()],
        customer: Some("acme".to_string()),
        expires_at: Some("2030-01-01".to_string()),
        validated_at: 1_700_000_000,
        token: token.map(str::to_string),
        machine_id: Some(get_machine_id()),
    }
}

/// Contract: `save_license` persists `<OMG_DATA_DIR>/license.json` readable
/// only by the owner (0600), `load_license` restores it field-for-field,
/// `remove_license` deletes it, is idempotent when absent, and loading after
/// removal yields `None`.
#[test]
#[serial]
fn license_persistence_round_trips_with_owner_only_permissions() {
    let dir = tempfile::TempDir::new().expect("data dir");
    let data_dir = dir.path().to_string_lossy().into_owned();

    with_test_env(&[("OMG_DATA_DIR", &data_dir)], || {
        let stored = sample_license("OMG-KEY-PERSIST", "pro", Some("cached.jwt.token"));

        save_license(&stored).expect("save must succeed");

        let path = dir.path().join("license.json");
        assert!(
            path.is_file(),
            "license.json must be written into the data dir"
        );

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("license metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "license.json must be owner-only (0600)");

        let loaded = load_license().expect("saved license must reload");
        assert_eq!(loaded.key, "OMG-KEY-PERSIST");
        assert_eq!(loaded.tier, "pro");
        assert_eq!(loaded.features, vec!["sbom"]);
        assert_eq!(loaded.customer.as_deref(), Some("acme"));
        assert_eq!(loaded.expires_at.as_deref(), Some("2030-01-01"));
        assert_eq!(loaded.validated_at, 1_700_000_000);
        assert_eq!(loaded.token.as_deref(), Some("cached.jwt.token"));
        // status() mirrors load_license().
        assert_eq!(
            status().expect("status mirrors load").key,
            "OMG-KEY-PERSIST"
        );

        remove_license().expect("remove must succeed");
        assert!(!path.exists(), "remove_license must delete license.json");
        assert!(load_license().is_none(), "removed license must not reload");

        // Removing again without a file is still Ok (idempotent).
        remove_license().expect("removing a missing license stays Ok");
    });
}

/// Contract: a malformed license.json is integrity-relevant state — it is
/// reported (warned) and treated as *no license*, never as a fabricated one.
#[test]
#[serial]
fn corrupt_license_file_degrades_to_no_license() {
    let dir = tempfile::TempDir::new().expect("data dir");
    std::fs::write(dir.path().join("license.json"), "{not json at all")
        .expect("seed corrupt license");
    let data_dir = dir.path().to_string_lossy().into_owned();

    with_test_env(&[("OMG_DATA_DIR", &data_dir)], || {
        assert!(
            load_license().is_none(),
            "corrupt license must load as none"
        );
        assert!(status().is_none(), "corrupt license must report none");
    });
}

/// Contract: a stored account whose JWT was not produced by the production
/// signing key is not a valid dashboard identity (`is_token_valid` is false,
/// `current_tier` stays Free).
#[test]
#[serial]
fn stored_enterprise_claim_without_verifiable_token_is_not_a_dashboard_identity() {
    let dir = tempfile::TempDir::new().expect("data dir");
    let license_json = serde_json::json!({
        "key": "OMG-ENT-CLAIMED",
        "tier": "enterprise",
        "features": ["policy", "sso"],
        "customer": "acme",
        "expires_at": null,
        "validated_at": 1_700_000_000,
        "token": "eyJhbGciOiJFZERTQSJ9.forged.claims",
        "machine_id": get_machine_id(),
    });
    std::fs::write(
        dir.path().join("license.json"),
        serde_json::to_string(&license_json).unwrap(),
    )
    .expect("seed claimed-enterprise license");
    let data_dir = dir.path().to_string_lossy().into_owned();

    with_test_env(&[("OMG_DATA_DIR", &data_dir)], || {
        let stored = load_license().expect("well-formed file must load");
        assert_eq!(stored.tier, "enterprise", "plaintext claim is preserved");
        assert!(!stored.is_token_valid(), "forged token must not validate");
        assert_eq!(
            stored.tier_enum(),
            Tier::Free,
            "unverifiable token degrades to Free"
        );

        assert_eq!(
            current_tier(),
            Tier::Free,
            "identity follows the verified token, not the plaintext tier"
        );
    });
}
