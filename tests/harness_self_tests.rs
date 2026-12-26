//! Self-tests for the shared integration-test harness (`tests/common`).
//!
//! Kept in a dedicated integration-test binary so harness tests compile and run
//! once instead of once per integration-test crate that includes `mod common`.

pub mod common;

use common::{TestConfig, command_timeout};
use std::time::Duration;

#[test]
fn explicit_timeout_overrides_inherited_timeout() {
    if common::isolated_fixture::run_isolated_test("explicit_timeout_overrides_inherited_timeout") {
        return;
    }
    temp_env::with_var("OMG_TEST_COMMAND_TIMEOUT_SECS", Some("7"), || {
        let timeout = command_timeout(&[("OMG_TEST_COMMAND_TIMEOUT_SECS", "2")]);
        assert_eq!(timeout, Duration::from_secs(2));
        assert_eq!(command_timeout(&[]), Duration::from_secs(7));
    });
}

#[test]
fn target_distro_override_takes_precedence_over_host_files() {
    let mut cfg = TestConfig {
        target_distro: Some("debian".to_string()),
        ..TestConfig::default()
    };
    assert!(!cfg.is_arch());
    assert!(cfg.is_debian());
    assert!(!cfg.is_ubuntu());

    cfg.target_distro = Some("ubuntu".to_string());
    assert!(!cfg.is_arch());
    assert!(!cfg.is_debian());
    assert!(cfg.is_ubuntu());

    cfg.target_distro = Some("arch".to_string());
    assert!(cfg.is_arch());
    assert!(!cfg.is_debian());
    assert!(!cfg.is_ubuntu());
}
