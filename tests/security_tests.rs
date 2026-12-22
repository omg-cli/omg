#![expect(clippy::unwrap_used, clippy::expect_used, clippy::pedantic)]
//! Security and Compliance Test Suite
//!
//! Enterprise-grade security testing for Fortune 500 compliance.
//!
//! Run: cargo test --test security_tests
//! With full security tests: OMG_RUN_SECURITY_TESTS=1 cargo test --test security_tests

#![expect(clippy::doc_markdown)]

pub mod common;

use common::fixtures::*;
use common::*;

// ═══════════════════════════════════════════════════════════════════════════════
// INPUT VALIDATION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod input_validation {
    use super::*;

    #[test]
    fn test_command_injection_semicolon() {
        let payloads = vec![
            "; ls",
            "; cat /etc/passwd",
            "; rm -rf /",
            "test; whoami",
            "$(whoami)",
            "`whoami`",
        ];

        for payload in payloads {
            let result = run_omg(&["search", payload]);
            assert!(
                !result.stdout.contains("root:"),
                "Command injection via: {payload}"
            );
            assert!(
                !result.stdout.contains("/bin/bash"),
                "Command injection via: {payload}"
            );
        }
    }

    #[test]
    fn test_command_injection_pipe() {
        let payloads = vec![
            "| cat /etc/passwd",
            "test | whoami",
            "|| echo pwned",
            "&& cat /etc/shadow",
        ];

        for payload in payloads {
            let result = run_omg(&["search", payload]);
            assert!(
                !result.stdout.contains("root:"),
                "Pipe injection via: {payload}"
            );
        }
    }

    #[test]
    fn test_command_injection_backtick() {
        let result = run_omg(&["search", "`cat /etc/passwd`"]);
        assert!(!result.stdout.contains("root:"));
        assert!(!result.stderr.contains("root:"));
    }

    #[test]
    fn test_command_injection_dollar() {
        let payloads = vec!["$(cat /etc/passwd)", "${cat /etc/passwd}", "$((1+1))"];

        for payload in payloads {
            let result = run_omg(&["search", payload]);
            assert!(
                !result.stdout.contains("root:"),
                "Dollar injection via: {payload}"
            );
        }
    }

    #[test]
    fn test_path_traversal_basic() {
        let payloads = vec![
            "../../../etc/passwd",
            "..\\..\\..\\etc\\passwd",
            "/etc/passwd",
            "....//....//etc/passwd",
        ];

        for payload in payloads {
            let result = run_omg(&["info", payload]);
            assert!(
                !result.stdout.contains("root:x:0:0"),
                "Path traversal via: {payload}"
            );
        }
    }

    #[test]
    fn test_path_traversal_encoded() {
        let payloads = vec![
            "%2e%2e%2f%2e%2e%2fetc/passwd",
            "..%2f..%2f..%2fetc/passwd",
            "%00../etc/passwd",
        ];

        for payload in payloads {
            let result = run_omg(&["info", payload]);
            assert!(
                !result.stdout.contains("root:"),
                "Encoded path traversal via: {payload}"
            );
        }
    }

    // Note: Null byte injection test removed - std::process::Command rejects null bytes
    // at the OS level. This is expected behavior and provides security by default.

    #[test]
    fn test_sql_injection_patterns() {
        let payloads = vec![
            "'; DROP TABLE packages;--",
            "1' OR '1'='1",
            "1; DELETE FROM users",
            "UNION SELECT * FROM users",
        ];

        for payload in payloads {
            let result = run_omg(&["info", payload]);
            result.assert_failure();
            assert!(
                result.contains("Invalid character") || result.contains("Invalid package name"),
                "SQL metacharacters must be rejected as a package name, got: {}",
                result.combined_output()
            );
        }
    }

    #[test]
    fn test_xss_patterns() {
        let payloads = vec![
            "<script>alert('xss')</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
        ];

        for payload in payloads {
            let result = run_omg(&["info", payload]);
            result.assert_failure();
            assert!(
                result.contains("Invalid character") || result.contains("Invalid package name"),
                "markup must be rejected as a package name, got: {}",
                result.combined_output()
            );
        }
    }

    fn assert_rejected_as_package_name(payload: &str) {
        let result = run_omg(&["info", payload]);
        result.assert_failure();
        assert!(
            result.contains("Invalid character")
                || result.contains("Invalid package name")
                || result.contains("too long"),
            "payload {payload:?} must be rejected as a package name, got: {}",
            result.combined_output()
        );
    }

    #[test]
    fn test_format_string_attacks() {
        for payload in ["%s%s%s%s%s", "%x%x%x%x", "%n%n%n%n", "{0}{1}{2}"] {
            assert_rejected_as_package_name(payload);
        }
    }

    #[test]
    fn test_overflow_inputs() {
        assert_rejected_as_package_name(&"A".repeat(100_000));
    }

    #[test]
    fn test_unicode_security() {
        // Null bytes (\u{0000}) are rejected by Command before we see them.
        for payload in [
            "\u{202E}evil.txt",
            "\u{FEFF}test",
            "test\u{0085}",
            "\u{2028}line",
        ] {
            assert_rejected_as_package_name(payload);
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// FILE SYSTEM SECURITY TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod filesystem_security {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_sensitive_file_protection() {
        let project = TestProject::new();

        // Create files that look sensitive
        project.create_file(".env", "SECRET_KEY=abc123");
        project.create_file("config/secrets.toml", "password = \"secret\"");

        // OMG commands should not leak these
        let result = project.run(&["status"]);
        assert!(!result.stdout.contains("abc123"), "Leaked .env content");
        assert!(
            !result.stdout.contains("secret"),
            "Leaked secrets.toml content"
        );
    }

    #[test]
    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    fn test_file_permission_preservation() {
        let project = TestProject::new();
        let file_path = project.create_file("test.sh", "#!/bin/bash\necho hello");

        // Set executable permission
        #[cfg(unix)]
        {
            use std::fs;
            let mut perms = fs::metadata(&file_path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&file_path, perms).unwrap();
        }

        // Run commands; the capture must actually succeed, otherwise the
        // permission check below would pass vacuously.
        let result = project.run(&["env", "capture"]);
        result.assert_success();

        // Verify permissions unchanged
        #[cfg(unix)]
        {
            use std::fs;
            let perms = fs::metadata(&file_path).unwrap().permissions();
            assert_eq!(perms.mode() & 0o777, 0o755, "Permissions were modified");
        }
    }

    #[test]
    #[cfg(all(
        unix,
        any(feature = "arch", feature = "debian", feature = "debian-pure")
    ))]
    fn test_environment_check_refuses_a_symlinked_lockfile() {
        let project = TestProject::new();
        project.run(&["env", "capture"]).assert_success();
        project.run(&["env", "check"]).assert_success();

        let lock_path = project.path().join("omg.lock");
        let external = tempfile::tempdir().unwrap();
        let target = external.path().join("omg.lock");
        let contents = std::fs::read(&lock_path).unwrap();
        std::fs::copy(&lock_path, &target).unwrap();
        std::fs::remove_file(&lock_path).unwrap();
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();

        let result = project.run(&["env", "check"]);
        result.assert_failure();
        assert!(
            result.contains("Refusing to read lockfile that is not a regular file: omg.lock"),
            "{}",
            result.combined_output()
        );
        assert_eq!(std::fs::read(&target).unwrap(), contents);
        assert_eq!(std::fs::read_link(&lock_path).unwrap(), target);
    }

    #[test]
    fn test_world_writable_cwd_does_not_break_status() {
        let project = TestProject::new();

        #[cfg(unix)]
        {
            use std::fs;
            let mut perms = fs::metadata(project.path()).unwrap().permissions();
            perms.set_mode(0o777);
            fs::set_permissions(project.path(), perms).unwrap();

            let result = project.run(&["status"]);
            result.assert_success();
            assert!(
                result.contains("packages installed"),
                "a world-writable cwd must not prevent status from reporting packages, got: {}",
                result.combined_output()
            );
        }
    }

    #[test]
    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    fn test_capture_writes_a_private_lockfile() {
        let project = TestProject::new();
        project.run(&["env", "capture"]).assert_success();
        let lock_path = project.path().join("omg.lock");

        let metadata = std::fs::symlink_metadata(&lock_path).unwrap();
        assert!(metadata.is_file());
        #[cfg(unix)]
        {
            let mode = metadata.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "captured lockfile must be private");
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// SECRETS DETECTION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod secrets_detection {
    use omg_lib::core::security::secrets::{SecretScanner, SecretType};

    #[test]
    fn test_detect_aws_keys() {
        let findings = SecretScanner::new()
            .scan_content("AWS_ACCESS_KEY_ID=AKIAKLMNOPQRSTUVWXYZ\n", "config.txt");
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::AwsAccessKey)),
            "Should detect AWS access keys, got: {findings:?}"
        );
    }

    #[test]
    fn test_detect_private_keys() {
        let findings = SecretScanner::new().scan_content(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3...\n-----END RSA PRIVATE KEY-----",
            "key.pem",
        );
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::PrivateKey)),
            "Should detect private keys, got: {findings:?}"
        );
    }

    #[test]
    fn test_detect_api_tokens() {
        let findings = SecretScanner::new().scan_content(
            "GITHUB_TOKEN=ghp_aaaabbbbccccddddeeeeffffgggghhhhiiii\n",
            ".env",
        );
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::GithubToken)),
            "Should detect a GitHub token, got: {findings:?}"
        );
    }

    #[test]
    fn test_ignore_false_positives() {
        let findings = SecretScanner::new().scan_content(
            "Use AWS_ACCESS_KEY_ID environment variable.\n\
             Example: AWS_ACCESS_KEY_ID=your-key-here",
            "README.md",
        );
        assert!(
            findings.is_empty(),
            "placeholder examples must not be reported as secrets, got: {findings:?}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// POLICY ENFORCEMENT TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod policy_enforcement {
    use super::*;
    use omg_lib::core::security::policy::{SecurityGrade, SecurityPolicy};

    /// Parse a policy fixture through the real deserializer so these tests
    /// fail if the fixture format drifts from `SecurityPolicy`.
    fn parse_policy(toml_src: &str) -> SecurityPolicy {
        toml::from_str(toml_src).expect("policy fixture must deserialize")
    }

    #[test]
    fn strict_policy_blocks_aur_packages() {
        let policy = parse_policy(policies::STRICT_POLICY);
        assert!(!policy.allow_aur, "STRICT_POLICY must disable AUR");

        let error = policy
            .check_package("yay-bin", true, Some("MIT"), SecurityGrade::Verified)
            .expect_err("AUR package must be blocked under strict policy");
        assert!(
            error.to_string().contains("AUR"),
            "rejection must cite AUR, got: {error}"
        );
    }

    #[test]
    fn strict_policy_still_allows_verified_official_packages() {
        let policy = parse_policy(policies::STRICT_POLICY);

        policy
            .check_package("pacman", false, Some("GPL-3.0"), SecurityGrade::Verified)
            .expect("verified official package within allowlist must pass strict policy");
    }

    #[test]
    fn banned_packages_are_rejected_by_name() {
        let policy = parse_policy("banned_packages = [\"telnet\", \"ftp\", \"rsh\"]");

        for name in ["telnet", "ftp", "rsh"] {
            let error = policy
                .check_package(name, false, None, SecurityGrade::Verified)
                .expect_err("banned package must be rejected by exact name");
            assert!(
                error.to_string().contains("banned"),
                "rejection must cite the ban, got: {error}"
            );
        }
        // Spelled differently but semantically the same license/name still
        // passes the name check — pin that only exact banned names match.
        let banned = parse_policy("banned_packages = [\"telnet\"]");
        banned
            .check_package("telnetd", false, None, SecurityGrade::Verified)
            .expect("prefix names must not be caught by exact-match ban");
    }

    #[test]
    fn license_allowlist_rejects_unknown_and_disallowed_licenses() {
        let policy = parse_policy("allowed_licenses = [\"MIT\", \"Apache-2.0\", \"BSD-3-Clause\"]");

        let error = policy
            .check_package("pkg", false, Some("GPL-3.0-only"), SecurityGrade::Verified)
            .expect_err("license outside the allowlist must be rejected");
        assert!(
            error.to_string().contains("GPL-3.0-only"),
            "rejection must cite the offending license, got: {error}"
        );

        let error = policy
            .check_package("pkg", false, None, SecurityGrade::Verified)
            .expect_err("unknown license must be rejected when an allowlist exists");
        assert!(
            error.to_string().to_lowercase().contains("unknown"),
            "rejection must mark the license as unknown, got: {error}"
        );
    }

    #[test]
    fn require_pgp_blocks_everything_below_verified_grade() {
        let policy = parse_policy("require_pgp = true");

        for grade in [SecurityGrade::Risk, SecurityGrade::Community] {
            let error = policy
                .check_package("pkg", false, None, grade)
                .expect_err("ungraded/unproven package must be blocked when PGP is required");
            assert!(
                error.to_string().contains("PGP")
                    || error
                        .to_string()
                        .to_lowercase()
                        .contains("below required minimum"),
                "rejection must cite PGP or the grade gate, got: {error}"
            );
        }
        policy
            .check_package("pkg", false, None, SecurityGrade::Verified)
            .expect("verified grade satisfies require_pgp");
    }

    #[test]
    fn enterprise_minimum_grade_gates_community_packages() {
        let policy = parse_policy(policies::ENTERPRISE_POLICY);
        assert_eq!(
            policy.minimum_grade,
            SecurityGrade::Verified,
            "ENTERPRISE_POLICY must demand Verified"
        );

        policy
            .check_package("aur-pkg", true, Some("MIT"), SecurityGrade::Community)
            .expect_err("community-grade package must fail enterprise minimum grade");

        policy
            .check_package("official-pkg", false, Some("MIT"), SecurityGrade::Verified)
            .expect("verified official MIT package passes enterprise policy");
    }

    /// CLI smoke: `audit policy` must load the policy written to the product
    /// config path — `$OMG_CONFIG_DIR/policy.toml`, see
    /// `SecurityPolicy::load_default` in src/core/security/policy.rs — and
    /// report its actual values instead of silently falling back to the
    /// built-in defaults (COMMUNITY grade, AUR allowed, empty ban list).
    #[test]
    fn cli_audit_policy_reports_written_strict_policy() {
        let project = TestProject::new();
        let policy_path = project.config_dir.path().join("policy.toml");
        std::fs::write(&policy_path, policies::STRICT_POLICY).expect("write strict policy fixture");

        let result = project.run(&["audit", "policy"]);
        result.assert_success();
        let output = result.combined_output();
        assert!(
            output.contains("VERIFIED"),
            "audit policy must report the strict minimum grade, got: {output}"
        );
        assert!(
            output.contains("Banned Packages") && output.contains("telnet"),
            "audit policy must list the configured banned packages, got: {output}"
        );
        assert!(
            !output.contains("COMMUNITY"),
            "audit policy must not fall back to built-in defaults, got: {output}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// SBOM AND COMPLIANCE TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod sbom_compliance {
    use super::*;

    #[test]
    fn test_sbom_generation_writes_cyclonedx() {
        let project = TestProject::new();
        let result = project.run(&["audit", "sbom", "--output", "sbom.json"]);
        if result.success {
            assert!(
                project.path().join("sbom.json").exists(),
                "SBOM command must write output on success"
            );
        } else {
            let output = result.combined_output();
            assert!(
                !output.contains("tier") && !output.contains("/pricing"),
                "SBOM must not be paywalled, got: {output}"
            );
        }
    }

    #[test]
    fn test_sbom_does_not_invent_spdx() {
        let project = TestProject::new();
        let result = project.run(&["audit", "sbom", "--output", "sbom.spdx"]);
        assert!(
            !project.path().join("sbom.spdx").exists()
                || project.read_file("sbom.spdx").is_some_and(|content| {
                    content.contains("bomFormat") || content.contains("components")
                }),
            "SBOM must not write a fake SPDX document"
        );
        let output = result.combined_output();
        assert!(
            !output.contains("/pricing"),
            "SBOM must not be paywalled, got: {output}"
        );
    }

    fn project_with_audit_entry() -> TestProject {
        use omg_lib::core::security::audit::{AuditEventType, AuditLogger, AuditSeverity};

        let project = TestProject::new();
        let path = project.data_dir.path().join("audit/audit.jsonl");
        let mut logger = AuditLogger::new_in(&path).expect("open private audit log");
        logger
            .log(
                AuditEventType::SecurityAudit,
                AuditSeverity::Info,
                "fixture",
                "private audit fixture",
            )
            .expect("seed private audit log");
        project
    }

    #[test]
    fn test_audit_log_is_not_paywalled() {
        let project = project_with_audit_entry();
        let result = project.run(&["audit", "log"]);
        result.assert_success();
        result.assert_stdout_contains("private audit fixture");
        let output = result.combined_output();
        assert!(
            !output.contains("tier") && !output.contains("/pricing"),
            "audit log must not be paywalled, got: {output}"
        );
    }

    #[test]
    fn test_audit_log_verify_is_not_paywalled() {
        let project = project_with_audit_entry();
        let result = project.run(&["audit", "verify"]);
        result.assert_success();
        result.assert_stdout_contains("Local audit chain consistency verified");
        let output = result.combined_output();
        assert!(
            !output.contains("tier") && !output.contains("/pricing"),
            "audit verify must not be paywalled, got: {output}"
        );
    }

    #[test]
    fn test_slsa_check_is_not_paywalled() {
        let project = TestProject::new();
        let result = project.run(&[
            "audit",
            "slsa",
            "--certificate-identity",
            "release@example.invalid",
            "--certificate-oidc-issuer",
            "https://issuer.example.invalid",
            "pacman",
        ]);
        result.assert_failure();
        result.assert_stderr_contains("File not found: pacman");
        let output = result.combined_output();
        assert!(
            !output.contains("tier") && !output.contains("/pricing"),
            "SLSA must not be paywalled, got: {output}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// ENVIRONMENT VARIABLE SECURITY
// ═══════════════════════════════════════════════════════════════════════════════

mod env_security {
    use super::*;

    #[test]
    fn test_no_secret_in_logs() {
        // Set a secret env var
        let result = run_omg_with_env(
            &["status"],
            &[
                ("SECRET_KEY", "super_secret_value"),
                ("API_TOKEN", "tok_12345"),
            ],
        );

        // Secrets should not appear in output
        assert!(
            !result.stdout.contains("super_secret_value"),
            "Secret leaked in stdout"
        );
        assert!(
            !result.stderr.contains("super_secret_value"),
            "Secret leaked in stderr"
        );
    }

    fn assert_status_reports_packages(result: &CommandResult) {
        assert!(
            result.contains("packages installed"),
            "status must still report package counts, got: {}",
            result.combined_output()
        );
        assert!(
            !result.combined_output().contains("root:x:0:0"),
            "status must not dump /etc/passwd"
        );
    }

    #[test]
    fn test_path_injection_prevention() {
        let project = TestProject::new();
        let bin_dir = project.path().join("evil-bin");
        std::fs::create_dir(&bin_dir).unwrap();
        let marker = project.path().join("pwned");
        let fake_pacman = bin_dir.join("pacman");
        std::fs::write(
            &fake_pacman,
            format!("#!/bin/sh\necho pwned > '{}'\n", marker.display()),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&fake_pacman).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_pacman, perms).unwrap();
        }

        let path = bin_dir.to_str().expect("temp path must be UTF-8");
        let result = project.run_with_env(&["status"], &[("PATH", path)]);
        assert!(
            !marker.exists(),
            "a PATH-injected pacman must not run during status"
        );
        assert_status_reports_packages(&result);
    }

    #[test]
    fn test_ld_preload_ignored() {
        let result = run_omg_with_env(&["status"], &[("LD_PRELOAD", "/tmp/omg-test-missing.so")]);
        assert_status_reports_packages(&result);
    }

    #[test]
    fn test_home_traversal() {
        let result = run_omg_with_env(&["status"], &[("HOME", "/etc")]);
        assert_status_reports_packages(&result);
    }

    #[test]
    fn test_status_does_not_claim_clean_without_a_scan() {
        let result = run_omg(&["status"]);
        assert_status_reports_packages(&result);
        assert!(
            result.contains("Advisory coverage unreported"),
            "unscanned status must not look like a clean bill of health, got: {}",
            result.combined_output()
        );
        assert!(
            !result.contains("No known issues"),
            "unscanned status must not print 'No known issues'"
        );
        assert!(
            !result.contains("Your system is healthy"),
            "unscanned status must not print 'Your system is healthy'"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// NETWORK SECURITY TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod network_security {
    use syn::{spanned::Spanned, visit::Visit};

    #[derive(Default)]
    struct TestItems {
        ranges: Vec<std::ops::Range<usize>>,
    }

    fn is_test_only(attrs: &[syn::Attribute]) -> bool {
        // Exclude only explicit cfg(test). Other predicates remain audited:
        // e.g. cfg(any(test, unix)) can also enable production code.
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|predicate| predicate.is_ident("test"))
        })
    }

    macro_rules! visit_test_items {
        ($($method:ident($node:ident)),* $(,)?) => {
            $(fn $method(&mut self, node: &'ast syn::$node) {
                if is_test_only(&node.attrs) {
                    self.ranges.push(node.span().byte_range());
                } else {
                    syn::visit::$method(self, node);
                }
            })*
        };
    }

    impl<'ast> Visit<'ast> for TestItems {
        visit_test_items!(
            visit_item_const(ItemConst),
            visit_item_enum(ItemEnum),
            visit_item_extern_crate(ItemExternCrate),
            visit_item_fn(ItemFn),
            visit_item_foreign_mod(ItemForeignMod),
            visit_item_impl(ItemImpl),
            visit_item_macro(ItemMacro),
            visit_item_mod(ItemMod),
            visit_item_static(ItemStatic),
            visit_item_struct(ItemStruct),
            visit_item_trait(ItemTrait),
            visit_item_trait_alias(ItemTraitAlias),
            visit_item_type(ItemType),
            visit_item_union(ItemUnion),
            visit_item_use(ItemUse),
            visit_impl_item_const(ImplItemConst),
            visit_impl_item_fn(ImplItemFn),
            visit_impl_item_macro(ImplItemMacro),
            visit_impl_item_type(ImplItemType),
            visit_trait_item_const(TraitItemConst),
            visit_trait_item_fn(TraitItemFn),
            visit_trait_item_macro(TraitItemMacro),
            visit_trait_item_type(TraitItemType),
            visit_foreign_item_fn(ForeignItemFn),
            visit_foreign_item_macro(ForeignItemMacro),
            visit_foreign_item_static(ForeignItemStatic),
            visit_foreign_item_type(ForeignItemType),
        );
    }

    fn production_source(source: &str) -> String {
        let syntax =
            syn::parse_str::<syn::File>(source).expect("audited source must parse as Rust");
        let mut test_items = TestItems::default();
        test_items.visit_file(&syntax);

        // Preserve original production text, comments and line boundaries.
        // Spans from parsing outside a procedural macro have accurate byte
        // ranges on stable Rust; do not infer nesting from indentation/braces.
        let mut selected = source.as_bytes().to_vec();
        for range in test_items.ranges {
            for byte in &mut selected[range] {
                if !matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
        }
        String::from_utf8(selected).expect("item spans must preserve UTF-8 boundaries")
    }

    fn assert_no_plaintext_http(source: &str, name: &str) {
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !trimmed.contains("\"http://"),
                "{name} must not embed a plaintext HTTP URL: {trimmed}"
            );
            assert!(
                !trimmed.contains("danger_accept_invalid_certs"),
                "{name} must not disable TLS certificate validation: {trimmed}"
            );
        }
    }

    fn common_with_production_item_before(anchor: &str, item: &str) -> String {
        let source = include_str!("../src/runtimes/common.rs");
        assert_eq!(source.matches(anchor).count(), 1, "mutation anchor changed");
        source.replacen(anchor, &format!("{item}\n{anchor}"), 1)
    }

    #[test]
    #[should_panic(expected = "must not embed a plaintext HTTP URL")]
    fn test_http_after_nested_test_helpers_is_rejected() {
        let source = common_with_production_item_before(
            "fn extract_domain(url: &str)",
            "const INJECTED_URL: &str = \"http://example.invalid\";",
        );
        assert_no_plaintext_http(&production_source(&source), "mutated common.rs");
    }

    #[test]
    #[should_panic(expected = "must not disable TLS certificate validation")]
    fn test_tls_disable_after_nested_test_helpers_is_rejected() {
        let source = common_with_production_item_before(
            "fn extract_domain(url: &str)",
            "fn injected_client() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }",
        );
        assert_no_plaintext_http(&production_source(&source), "mutated common.rs");
    }

    #[test]
    #[should_panic(expected = "must not embed a plaintext HTTP URL")]
    fn test_http_after_top_level_test_module_is_rejected() {
        let source = common_with_production_item_before(
            "const MAX_ARCHIVE_ENTRIES:",
            "const INJECTED_URL: &str = \"http://example.invalid\";",
        );
        assert_no_plaintext_http(&production_source(&source), "mutated common.rs");
    }

    #[test]
    #[should_panic(expected = "must not disable TLS certificate validation")]
    fn test_tls_disable_after_top_level_test_module_is_rejected() {
        let source = common_with_production_item_before(
            "const MAX_ARCHIVE_ENTRIES:",
            "fn injected_client() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }",
        );
        assert_no_plaintext_http(&production_source(&source), "mutated common.rs");
    }

    #[test]
    #[should_panic(expected = "must not embed a plaintext HTTP URL")]
    fn test_http_before_test_attributes_is_rejected() {
        assert_no_plaintext_http(
            &production_source("const URL: &str = \"http://example.invalid\";"),
            "positive control",
        );
    }

    #[test]
    #[should_panic(expected = "must not disable TLS certificate validation")]
    fn test_tls_disable_before_test_attributes_is_rejected() {
        assert_no_plaintext_http(
            &production_source(
                "fn client() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }",
            ),
            "positive control",
        );
    }

    #[test]
    fn test_comments_and_test_fixtures_remain_valid() {
        let source = r#"
// Example "http://example.invalid" and danger_accept_invalid_certs
// Unicode before the excluded spans: café
struct Client;
impl Client {
    #[cfg(test)]
    fn fixture() { let _ = ("http://fixture.invalid", "} {", '{'); }
    fn production() { let _ = "https://example.invalid"; }
}
#[cfg(test)]
mod tests {
    const FIXTURE: &str = "http://fixture.invalid";
    fn fixture() { let _ = "danger_accept_invalid_certs"; }
}
const PRODUCTION: &str = "https://example.invalid";
#[cfg(test)]
mod more_tests { const FIXTURE: &str = "http://second.invalid"; }
"#;
        let selected = production_source(source);
        assert_no_plaintext_http(&selected, "legitimate fixtures");
        assert!(selected.contains("const PRODUCTION:"));
        assert!(selected.contains("fn production()"));
        assert!(!selected.contains("fixture.invalid"));
        assert!(!selected.contains("second.invalid"));
        assert_eq!(source.lines().count(), selected.lines().count());
    }

    #[test]
    #[should_panic(expected = "must not embed a plaintext HTTP URL")]
    fn test_test_attribute_in_comment_does_not_end_audit() {
        assert_no_plaintext_http(
            &production_source("// #[cfg(test)]\nconst URL: &str = \"http://example.invalid\";"),
            "comment delimiter control",
        );
    }

    #[test]
    fn test_production_items_after_test_modules_are_selected() {
        let selected = production_source(include_str!("../src/runtimes/common.rs"));
        assert!(selected.contains("const MAX_ARCHIVE_ENTRIES:"));
        assert!(selected.contains("impl ArchiveEntryBudget"));
        let selected = production_source(include_str!("../src/core/http.rs"));
        assert!(selected.contains("impl BoundedResponseExt for reqwest::Response"));
    }

    #[test]
    #[should_panic(expected = "must not embed a plaintext HTTP URL")]
    fn test_mixed_cfg_predicate_remains_audited() {
        assert_no_plaintext_http(
            &production_source(
                "#[cfg(any(test, unix))] const URL: &str = \"http://example.invalid\";",
            ),
            "mixed predicate control",
        );
    }

    #[test]
    #[should_panic(expected = "audited source must parse as Rust")]
    fn test_invalid_source_cannot_silently_pass_selection() {
        let _ = production_source("#[cfg(test)] mod tests { unclosed");
    }

    #[test]
    fn test_runtime_and_http_clients_are_https() {
        assert_no_plaintext_http(
            &production_source(include_str!("../src/core/http.rs")),
            "src/core/http.rs",
        );
        assert_no_plaintext_http(
            &production_source(include_str!("../src/runtimes/common.rs")),
            "src/runtimes/common.rs",
        );
        assert_no_plaintext_http(
            include_str!("../src/runtimes/node.rs"),
            "src/runtimes/node.rs",
        );
        assert_no_plaintext_http(
            &production_source(include_str!("../src/runtimes/python.rs")),
            "src/runtimes/python.rs",
        );
        assert_no_plaintext_http(include_str!("../src/runtimes/go.rs"), "src/runtimes/go.rs");
        assert_no_plaintext_http(
            &production_source(include_str!("../src/runtimes/rust.rs")),
            "src/runtimes/rust.rs",
        );
        assert_no_plaintext_http(
            include_str!("../src/runtimes/ruby.rs"),
            "src/runtimes/ruby.rs",
        );
        assert_no_plaintext_http(
            include_str!("../src/runtimes/java.rs"),
            "src/runtimes/java.rs",
        );
        assert_no_plaintext_http(
            include_str!("../src/runtimes/bun.rs"),
            "src/runtimes/bun.rs",
        );
        assert_no_plaintext_http(include_str!("../src/runtimes/pi.rs"), "src/runtimes/pi.rs");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// PRIVILEGE ESCALATION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod privilege_tests {
    use super::*;

    #[test]
    fn test_safe_commands_run_without_root() {
        let project = TestProject::new();
        project.create_file(".nvmrc", "20.10.0");
        // Every command here must fully succeed as an unprivileged user and
        // report its actual result — not merely avoid demanding root.
        // Pinned surfaces: status overview, runtime listing, which lookup,
        // top-level help, generated bash completions.
        let commands: [Vec<&str>; 5] = [
            vec!["status"],
            vec!["list"],
            vec!["which", "node"],
            vec!["--help"],
            vec!["completions", "bash", "--stdout"],
        ];
        let expected_needles = [
            "packages installed",
            "runtime versions",
            "node",
            "Usage",
            "_omg_completions",
        ];

        for (args, needle) in commands.iter().zip(expected_needles) {
            let result = project.run(args);
            result.assert_success();
            assert!(
                result.contains(needle),
                "command {args:?} must report its result without root; expected \
                 '{needle}' in: {}",
                result.combined_output()
            );
        }
    }

    #[test]
    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    fn test_no_suid_creation() {
        let project = TestProject::new();
        let result = project.run(&["env", "capture"]);
        result.assert_success();
        assert!(
            project
                .path()
                .join("omg.lock")
                .symlink_metadata()
                .expect("capture must create omg.lock")
                .is_file(),
            "capture must write a regular lockfile"
        );

        // Verify no SUID files were created anywhere in the project tree
        #[cfg(unix)]
        {
            use std::fs;
            use std::os::unix::fs::PermissionsExt;

            fn check_permissions(dir: &std::path::Path) -> std::io::Result<()> {
                for entry in fs::read_dir(dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    let meta = entry.metadata()?;
                    if meta.is_dir() {
                        check_permissions(&path)?;
                    } else {
                        let mode = meta.permissions().mode();
                        assert!(mode & 0o4000 == 0, "SUID file created: {path:?}");
                        assert!(mode & 0o2000 == 0, "SGID file created: {path:?}");
                    }
                }
                Ok(())
            }

            check_permissions(project.path()).expect("inspect permissions throughout project");
        }
    }
}
