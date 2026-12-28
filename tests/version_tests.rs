#![cfg(feature = "arch")]
//! Integration tests for `omg_lib`'s Arch version parsing helpers.
//!
//! Run:
//!   cargo test --test version_tests --features arch

use omg_lib::package_managers::types::zero_version;
use omg_lib::package_managers::{parse_version, parse_version_or_zero};

mod parse_version_tests {
    use super::*;

    #[test]
    fn test_parse_version_round_trips_real_arch_versions() {
        for raw in [
            "1.2.3",
            "2.0.0-1",
            "1:6.6.15.arch1-1",
            "20240124.r0.g1234567",
            "2.1.3~rc1",
            "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20",
        ] {
            let parsed =
                parse_version(raw).unwrap_or_else(|| panic!("expected valid Arch version: {raw}"));
            assert_eq!(parsed.to_string(), raw);
        }
    }

    #[test]
    fn test_parse_version_rejects_empty_and_nul_bytes() {
        assert!(parse_version("").is_none());
        assert!(parse_version("1.2.3\0").is_none());
        assert!(parse_version("1.0\0-1").is_none());
    }

    #[test]
    fn test_parse_version_ordering_matches_update_direction() {
        let old = parse_version("121.0-1").unwrap_or_else(|| panic!("expected valid Arch version"));
        let new = parse_version("122.0-2").unwrap_or_else(|| panic!("expected valid Arch version"));
        assert!(new > old);
    }
}

mod parse_version_or_zero_tests {
    use super::*;

    /// Test that parse_version_or_zero returns a version or zero
    #[test]
    fn test_parse_version_or_zero_values() {
        assert_eq!(parse_version_or_zero("1.2.3").to_string(), "1.2.3");
        assert_eq!(
            parse_version_or_zero(""),
            zero_version(),
            "unparseable input must become the zero version"
        );
        assert_eq!(parse_version_or_zero("").to_string(), "0");
        assert_eq!(
            parse_version_or_zero("1.2.3\0"),
            zero_version(),
            "NUL-containing input must fall back to the zero version"
        );
        assert_eq!(parse_version_or_zero("2.0.0-1").to_string(), "2.0.0-1");
        let long_ver = "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20";
        assert_eq!(parse_version_or_zero(long_ver).to_string(), long_ver);
    }
}
