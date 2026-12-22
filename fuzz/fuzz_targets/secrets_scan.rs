#![no_main]

//! Fuzz target for `omg_lib::core::security::secrets::SecretScanner::scan_content`.
//!
//! Exercises all 22 built-in credential regexes, placeholder filtering, and
//! UTF-8-safe redaction against untrusted file contents.
//!
//! Citations:
//! - Rust Fuzz Book: https://rust-fuzz.github.io/book/
//! - LLVM libFuzzer Docs: https://llvm.org/docs/LibFuzzer.html
//! - CWE-798 (Hard-coded Credentials) / CWE-532 (Log Exposure)

use libfuzzer_sys::fuzz_target;
use omg_lib::core::security::secrets::{SecretScanner, SecretType};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };

    let scanner = SecretScanner::new();
    let first = scanner.scan_content(content, "fuzz.txt");
    let second = scanner.scan_content(content, "fuzz.txt");

    assert_eq!(
        first.len(),
        second.len(),
        "secret scanning must be deterministic"
    );
    for (left, right) in first.iter().zip(&second) {
        assert_eq!(left.secret_type, right.secret_type);
        assert_eq!(left.file_path, "fuzz.txt");
        assert_eq!(left.line_number, right.line_number);
        assert!(left.line_number >= 1, "line numbers must be 1-based");
        assert_eq!(left.severity, right.severity);
        assert_eq!(left.redacted, right.redacted);
        assert!(
            !left.redacted.is_empty(),
            "redacted token must never be empty"
        );
        if left.secret_type == SecretType::GenericPassword {
            assert_eq!(
                left.redacted, "********",
                "passwords must never leak plaintext characters"
            );
        }
    }
});
