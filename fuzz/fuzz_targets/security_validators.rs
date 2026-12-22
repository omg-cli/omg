#![no_main]

//! Fuzz target for untrusted-input validators, CVSS severity parser, and
//! terminal escape sanitizer in `omg_lib`.
//!
//! Citations:
//! - Rust Fuzz Book: https://rust-fuzz.github.io/book/
//! - ECMA-48 / Unicode TR36 (terminal control & bidi spoofing sanitization)
//! - FIRST CVSS v3.1 / v4.0 scoring bounds [0.0, 10.0]
//! - CWE-22 (Path Traversal) / CWE-78 (OS Command Injection)

use libfuzzer_sys::fuzz_target;
use omg_lib::cli::style::sanitize_terminal_text;
use omg_lib::core::security::validation::{
    is_local_debian_package_file, is_local_package_file, validate_debian_package_name_or_file,
    validate_debian_package_specs, validate_image_ref, validate_relative_path,
    validate_runtime_version, validate_version,
};
use omg_lib::core::security::vulnerability::parse_severity_score;

fuzz_target!(|data: &[u8]| {
    if data.len() > 16_384 {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    // Relative path validation invariants
    let rel = validate_relative_path(input);
    assert_eq!(rel, validate_relative_path(input));
    if input.is_empty()
        || input.len() > 4096
        || input.contains('\0')
        || input.starts_with('/')
        || input.contains("..")
        || input.contains("//")
    {
        assert!(rel.is_err(), "unsafe relative path accepted: {input:?}");
    }

    // Version and runtime-version validation invariants
    let ver = validate_version(input);
    assert_eq!(ver, validate_version(input));
    if input.is_empty()
        || input.len() > 128
        || matches!(input, "." | "..")
        || input.starts_with('-')
    {
        assert!(ver.is_err(), "unsafe version accepted: {input:?}");
    }

    let rt_ver = validate_runtime_version(input);
    assert_eq!(rt_ver, validate_runtime_version(input));
    if input.eq_ignore_ascii_case("current")
        || input.contains(':')
        || input.contains('~')
        || matches!(input, "." | "..")
        || input.starts_with('-')
    {
        assert!(
            rt_ver.is_err(),
            "unsafe runtime version accepted: {input:?}"
        );
    }

    // Container image reference validation invariants
    let img = validate_image_ref(input);
    assert_eq!(img, validate_image_ref(input));
    if input.is_empty()
        || input.len() > 256
        || input.contains("..")
        || !input
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
    {
        assert!(img.is_err(), "unsafe image ref accepted: {input:?}");
    }

    // Debian spec and local archive predicates (determinism + panic-freedom)
    let owned = input.to_owned();
    assert_eq!(
        validate_debian_package_specs(std::slice::from_ref(&owned)),
        validate_debian_package_specs(std::slice::from_ref(&owned))
    );
    assert_eq!(
        validate_debian_package_name_or_file(input),
        validate_debian_package_name_or_file(input)
    );
    assert_eq!(is_local_package_file(input), is_local_package_file(input));
    assert_eq!(
        is_local_debian_package_file(input),
        is_local_debian_package_file(input)
    );

    // OSV / CVSS severity score parser bounds
    let score = parse_severity_score(input);
    assert_eq!(score, parse_severity_score(input));
    if let Some(value) = score {
        assert!(
            value.is_finite() && (0.0..=10.0).contains(&value),
            "out-of-bounds severity score {value} for {input:?}"
        );
    }

    // Terminal text sanitizer idempotence and control-character stripping
    let sanitized = sanitize_terminal_text(input);
    assert_eq!(
        sanitize_terminal_text(&sanitized),
        sanitized,
        "sanitize_terminal_text must be idempotent"
    );
    assert!(
        !sanitized.chars().any(char::is_control),
        "sanitized text retained control characters: {sanitized:?}"
    );
});
