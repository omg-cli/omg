use super::completion::{
    TOOL_COMMANDS, catalog_completion_names, complete_runtime_versions, is_safe_completion,
    package_completion_requires_backend,
};
use super::rollback::{
    RollbackAction, history_entry_by_prefix, normalize_transaction_id, rollback_action,
    rollback_requires_backend, validate_rollback_consent,
};
#[cfg(feature = "arch")]
use super::rollback::{find_cached_arch_package_in, rollback_with_aur_rebuild};
use super::status::status_requires_backend;
#[cfg(unix)]
use super::{complete, stats, stats::print_dashboard_sync_hint};
use anyhow::Result;
#[cfg(unix)]
use std::process::Command;

#[test]
fn fedora_completion_only_deduplicates_exact_rpm_identities() {
    use crate::package_managers::Backend;

    let candidates =
        ["widget.lib.x86_64", "widget.lib.i686", "widget.lib.x86_64"].map(str::to_owned);
    assert_eq!(
        catalog_completion_names(Backend::Fedora, Vec::from(candidates)),
        ["widget.lib.i686", "widget.lib.x86_64"]
    );
}

#[serial_test::serial]
#[test]
fn complete_runtime_versions_returns_installed_versions() {
    let dir = tempfile::tempdir().expect("temp dir");
    let version_dir = dir.path().join("versions/node/20.11.0");
    std::fs::create_dir_all(&version_dir).expect("create installed runtime dir");
    std::fs::write(version_dir.join(".omg-install-complete"), b"").expect("write install marker");
    let data_dir = dir.path().to_path_buf();
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
            ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
        ],
        || {
            let engine = crate::core::completion::CompletionEngine::new();
            let results =
                complete_runtime_versions(&engine, "20", "node").expect("complete node versions");
            assert!(results.iter().any(|version| version == "20.11.0"));
        },
    );
}

#[cfg(unix)]
fn presentation_fixture_output(case: &str) -> String {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::commands::tests::presentation_fixture_child",
            "--nocapture",
        ])
        .env("OMG_PRESENTATION_FIXTURE", case)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "presentation fixture failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("PRESENTATION_FIXTURE_COMPLETED"));
    stdout
}

#[cfg(unix)]
#[test]
fn presentation_fixture_child() {
    use std::os::unix::fs::PermissionsExt;

    let Ok(case) = std::env::var("OMG_PRESENTATION_FIXTURE") else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let data = directory.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = directory.path().join("omg");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("config.toml"), "telemetry_enabled = true\n").unwrap();
    if case == "remove" {
        std::fs::write(
            data.join("mock_state_apt.json"),
            br#"{"installed":["widget.i686","widget.x86_64"],"available":{"uninstalled":"1"}}"#,
        )
        .unwrap();
    }
    let fixture = directory.path().to_str().unwrap();
    let config = config.to_str().unwrap();
    let data = data.to_str().unwrap();
    temp_env::with_vars(
        [
            ("HOME", Some(fixture)),
            ("XDG_CONFIG_HOME", Some(fixture)),
            ("OMG_CONFIG_DIR", Some(config)),
            ("XDG_DATA_HOME", Some(fixture)),
            ("OMG_DATA_DIR", Some(data)),
            ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
            ("OMG_TEST_MODE", (case == "remove").then_some("1")),
            ("OMG_TEST_DISTRO", (case == "remove").then_some("debian")),
            (
                "OMG_DISABLE_TELEMETRY",
                if case == "stats-stored" {
                    Some("1")
                } else {
                    None
                },
            ),
            ("OMG_TELEMETRY", None),
            ("OMG_DASHBOARD_TOKEN", None),
            ("NO_COLOR", Some("1")),
        ],
        || {
            assert_eq!(
                crate::config::Settings::config_path().unwrap(),
                std::path::Path::new(config).join("config.toml"),
                "presentation fixture must use its private configuration"
            );
            assert!(
                crate::config::Settings::load().unwrap().telemetry_enabled,
                "private settings must preserve explicit telemetry consent"
            );
            match case.as_str() {
                "stats-stored" | "stats-unlinked" | "stats-tokenless" | "stats-invalid" => {
                    if case != "stats-unlinked" {
                        let record = crate::core::license::StoredLicense {
                            key: "fixture-only".to_string(),
                            tier: "free".to_string(),
                            features: Vec::new(),
                            customer: None,
                            expires_at: None,
                            validated_at: 0,
                            token: (case == "stats-invalid")
                                .then(|| "fixture-invalid-token".to_string()),
                            machine_id: None,
                        };
                        std::fs::write(
                            std::path::Path::new(data).join("license.json"),
                            serde_json::to_vec(&record).unwrap(),
                        )
                        .unwrap();
                    }
                    stats(false).unwrap();
                }
                "env" | "new" | "tool" | "use" | "sy" | "remove" => {
                    println!("COMPLETIONS_BEGIN");
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(complete("bash", "", &case, Some(&format!("omg {case} "))))
                        .unwrap();
                    println!("COMPLETIONS_END");
                }
                "stats-valid-presentation" => {
                    // Classification seam: signature verification is covered
                    // by license tests, not bypassed in production stats.
                    let telemetry_enabled = !crate::core::telemetry::is_telemetry_opt_out();
                    assert!(telemetry_enabled, "private config must opt in");
                    print_dashboard_sync_hint(telemetry_enabled, true);
                }
                _ => panic!("unknown presentation fixture {case}"),
            }
        },
    );
    println!("PRESENTATION_FIXTURE_COMPLETED");
}

#[cfg(unix)]
#[test]
fn stats_stored_license_does_not_claim_disabled_sync_succeeded() {
    let output = presentation_fixture_output("stats-stored");
    assert!(!output.contains("Synced to dashboard"), "{output}");
    assert!(output.contains("Dashboard sync disabled"), "{output}");
}

#[cfg(all(unix, feature = "license"))]
#[test]
fn stats_unlinked_hint_uses_an_accepted_secret_input_option() {
    use clap::Parser;

    let output = presentation_fixture_output("stats-unlinked");
    assert!(
        output.contains("omg account link --token-stdin"),
        "{output}"
    );
    assert!(!output.contains("<token>"), "{output}");
    crate::cli::Cli::try_parse_from(["omg", "account", "link", "--token-stdin"])
        .expect("the printed hint must parse without placing a token in argv");
}

#[cfg(all(unix, feature = "license"))]
#[test]
fn stats_tokenless_or_invalid_license_does_not_imply_dashboard_configuration() {
    for case in ["stats-tokenless", "stats-invalid"] {
        let output = presentation_fixture_output(case);
        assert!(!output.contains("Synced to dashboard"), "{output}");
        assert!(!output.contains("Dashboard sync configured"), "{output}");
        assert!(
            output.contains("omg account link --token-stdin"),
            "{output}"
        );
        assert!(!output.contains("fixture-invalid-token"), "{output}");
        assert!(!output.contains("fixture-only"), "{output}");
    }
}

#[cfg(unix)]
#[test]
fn stats_valid_configuration_is_not_presented_as_a_completed_upload() {
    let output = presentation_fixture_output("stats-valid-presentation");
    assert!(output.contains("Dashboard sync configured"), "{output}");
    assert!(!output.contains("Synced to dashboard"), "{output}");
    assert!(!output.contains("--token-stdin"), "{output}");
}

#[cfg(unix)]
fn emitted_completion_words(case: &str) -> Vec<String> {
    let output = presentation_fixture_output(case);
    output
        .split_once("COMPLETIONS_BEGIN\n")
        .unwrap()
        .1
        .split_once("COMPLETIONS_END")
        .unwrap()
        .0
        .lines()
        .map(str::to_string)
        .collect()
}

#[cfg(unix)]
#[test]
fn runtime_selection_alias_completes_the_same_names() {
    let runtimes = emitted_completion_words("use");
    assert!(runtimes.iter().any(|runtime| runtime == "node"));
    assert_eq!(emitted_completion_words("sy"), runtimes);
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn remove_completion_uses_the_installed_catalog() {
    let fixture_available = !crate::core::is_root();
    let installed = fixture_available.then(|| {
        let mut packages = emitted_completion_words("remove");
        packages.sort_unstable();
        packages
    });
    assert_eq!(
        installed,
        fixture_available.then(|| vec!["widget.i686".to_string(), "widget.x86_64".to_string()])
    );
}

#[cfg(unix)]
#[test]
fn env_completion_exposes_every_accepted_subcommand() {
    use clap::{CommandFactory, Parser};

    let words = emitted_completion_words("env");
    let parser = crate::cli::Cli::command();
    for command in parser.find_subcommand("env").unwrap().get_subcommands() {
        assert!(
            words.iter().any(|word| word == command.get_name()),
            "missing {} in {words:?}",
            command.get_name()
        );
    }
    for (command, option) in [("export", "--source-target"), ("plan", "--target")] {
        crate::cli::Cli::try_parse_from(["omg", "env", command, option, "fedora-x86_64"])
            .expect("completed portable commands must accept Fedora");
    }
}

#[cfg(unix)]
#[test]
fn project_completion_only_offers_accepted_templates() {
    use clap::{Parser, ValueEnum};

    let words = emitted_completion_words("new");
    for word in &words {
        crate::cli::Cli::try_parse_from(["omg", "new", word, "fixture-project"])
            .unwrap_or_else(|error| panic!("offered template {word} is rejected: {error}"));
    }
    for stack in crate::cli::args::ProjectStack::value_variants() {
        let value = stack.to_possible_value().unwrap();
        assert!(
            words.iter().any(|word| word == value.get_name()),
            "missing {} in {words:?}",
            value.get_name()
        );
    }
}

#[test]
fn tool_subcommand_completion_matches_the_command_enum() {
    assert_eq!(
        TOOL_COMMANDS,
        &["install", "list", "remove", "update", "search", "registry"]
    );

    #[cfg(unix)]
    {
        use clap::{CommandFactory, Parser};
        use std::collections::BTreeSet;

        let words = emitted_completion_words("tool");
        let expected =
            BTreeSet::from(["install", "list", "remove", "update", "search", "registry"]);
        let offered = words.iter().map(String::as_str).collect::<BTreeSet<_>>();
        assert_eq!(
            offered, expected,
            "live tool completion must expose the accepted inventory"
        );
        assert_eq!(
            words.len(),
            6,
            "live tool completion must not duplicate candidates"
        );
        let parser = crate::cli::Cli::command();
        let accepted = parser
            .find_subcommand("tool")
            .expect("tool command")
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            accepted, expected,
            "tool completion must agree with the actual parser"
        );
        crate::cli::Cli::try_parse_from(["omg", "tool", "registry"])
            .expect("emitted registry command must be accepted");
    }
}

#[test]
fn package_completion_without_backend_is_an_error() {
    let error = package_completion_requires_backend()
        .expect_err("completion with no backend must not look like an empty catalog");
    assert!(
        error
            .to_string()
            .contains("not available without an Arch or Debian package backend"),
        "got: {error}"
    );
}

#[test]
fn rollback_consent_accepts_interactive_confirmation_or_yes_flag() {
    assert!(validate_rollback_consent(true, false).is_ok());
    assert!(validate_rollback_consent(true, true).is_ok());
    assert!(validate_rollback_consent(false, true).is_ok());
    let error = validate_rollback_consent(false, false)
        .expect_err("unattended rollback without --yes must fail");
    assert!(error.to_string().contains("requires --yes"));
}

#[test]
fn rollback_without_backend_is_an_error() {
    let error = rollback_requires_backend(&["bash=5.2".to_string()])
        .expect_err("rollback with no backend must not look like success");
    let message = error.to_string();
    assert!(
        message.contains("not available without the Arch or APT backend"),
        "got: {message}"
    );
    assert!(
        message.contains("bash=5.2"),
        "packages to restore must be in the error, got: {message}"
    );
}

fn transaction(
    transaction_type: crate::core::history::TransactionType,
    source: &str,
    old_version: Option<&str>,
    success: bool,
) -> crate::core::history::Transaction {
    crate::core::history::Transaction {
        id: "test".to_string(),
        timestamp: jiff::Timestamp::now(),
        transaction_type,
        changes: vec![crate::core::history::PackageChange {
            architecture: None,
            name: "example".to_string(),
            old_version: old_version.map(str::to_string),
            new_version: Some("2.0-1".to_string()),
            source: source.to_string(),
        }],
        success,
    }
}

#[cfg(feature = "arch")]
#[test]
fn aur_rollback_records_the_rebuilt_version_on_partial_success() -> Result<()> {
    use crate::core::history::{HistoryManager, PackageChange, TransactionType};

    const CASE: &str =
        "cli::commands::tests::aur_rollback_records_the_rebuilt_version_on_partial_success";
    const CHILD: &str = "OMG_TEST_AUR_ROLLBACK_HISTORY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir()?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", CASE, "--nocapture"])
            .env(CHILD, "1")
            .env("OMG_TEST_MODE", "1")
            .env("OMG_TEST_DISTRO", "arch")
            .env("OMG_DATA_DIR", directory.path())
            .env("OMG_CONFIG_DIR", directory.path().join("config"))
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("example restored as 1.1-1"), "{stdout}");
        return Ok(());
    }

    let mut target = transaction(TransactionType::Update, "aur", Some("1.0-1"), true);
    target.id = "a1b2".to_owned();
    target.changes.push(PackageChange {
        architecture: None,
        name: "unavailable".to_owned(),
        old_version: Some("1.0-1".to_owned()),
        new_version: Some("2.0-1".to_owned()),
        source: "aur".to_owned(),
    });
    let history = HistoryManager::new()?;
    history.save(std::slice::from_ref(&target))?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let result = runtime.block_on(rollback_with_aur_rebuild(
        Some(target.id),
        true,
        async |_, name, requested| {
            assert_eq!(requested, "1.0-1");
            anyhow::ensure!(name == "example", "historical source unavailable");
            Ok("1.1-1".to_owned())
        },
    ));
    let error = result.expect_err("one archive could not be restored");
    assert!(
        error
            .to_string()
            .contains("1 AUR package(s) could not be downgraded")
    );
    let entries = history.load()?;
    assert_eq!(entries.len(), 2);
    assert!(entries[1].success);
    assert_eq!(entries[1].changes.len(), 1);
    assert_eq!(entries[1].changes[0].name, "example");
    assert_eq!(entries[1].changes[0].new_version.as_deref(), Some("1.1-1"));
    Ok(())
}

#[test]
fn install_rollback_refuses_unproven_package_removal() {
    for source in ["pacman", "local", "aur"] {
        let mut recorded = transaction(
            crate::core::history::TransactionType::Install,
            source,
            None,
            true,
        );
        for version in [None, Some("1-1".to_owned())] {
            recorded.changes[0].new_version = version;
            let error = rollback_action(&recorded)
                .expect_err("install history does not prove this package was newly installed");
            assert!(error.to_string().contains("newly installed"), "{error:#}");
        }
    }
}

#[test]
fn rollback_plan_restores_official_updates() -> Result<()> {
    assert_eq!(
        rollback_action(&transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("1.0-1"),
            true,
        ))?,
        RollbackAction::Restore {
            official: vec![("example".to_string(), "1.0-1".to_string())],
            rebuild_from_aur: vec![],
        }
    );
    Ok(())
}

#[test]
fn mixed_official_and_aur_updates_roll_back_officials_and_report_aur() -> Result<()> {
    // Regression: mixed transactions used to be refused outright, making
    // the most common real-world update permanently unrollbackable.
    let mut mixed = transaction(
        crate::core::history::TransactionType::Update,
        "core",
        Some("6.6.0"),
        true,
    );
    mixed.changes.push(crate::core::history::PackageChange {
        architecture: None,
        name: "paru".to_string(),
        old_version: Some("1.9.0".to_string()),
        new_version: Some("2.0.0".to_string()),
        source: "aur".to_string(),
    });

    assert_eq!(
        rollback_action(&mixed)?,
        RollbackAction::Restore {
            official: vec![("example".to_string(), "6.6.0".to_string())],
            rebuild_from_aur: vec![("paru".to_string(), "1.9.0".to_string())],
        }
    );
    Ok(())
}

#[test]
fn rollback_accepts_displayed_prefixes_and_persisted_uuids() -> Result<()> {
    assert_eq!(normalize_transaction_id("A1B2C3D4")?, "a1b2c3d4");
    assert_eq!(
        normalize_transaction_id("b69d428a-f73b-441c-8d8c-628550e063af")?,
        "b69d428a-f73b-441c-8d8c-628550e063af"
    );
    assert!(normalize_transaction_id("").is_err());
    assert!(normalize_transaction_id("../../history").is_err());
    assert!(normalize_transaction_id("b69d428a-f73b-441c-8d8c").is_err());
    Ok(())
}

#[test]
fn compact_rollback_prefixes_resolve_stored_uuids_and_preserve_ambiguity() -> Result<()> {
    use crate::core::history::TransactionType;
    let mut first = transaction(TransactionType::Update, "core", Some("1.0-1"), true);
    first.id = "b69d428a-f73b-441c-8d8c-628550e063af".to_owned();
    let mut second = first.clone();
    second.id = "b69d428a-f73c-441c-8d8c-628550e063af".to_owned();
    let entries = [first, second];

    for id in [
        "B69D428AF73B",
        "b69d428af73b441c8d8c628550e063af",
        "b69d428a-f73b-441c-8d8c-628550e063af",
    ] {
        let selected = history_entry_by_prefix(&entries, &normalize_transaction_id(id)?)?;
        assert_eq!(selected.id, entries[0].id);
    }
    let error = history_entry_by_prefix(&entries, "b69d428af73")
        .expect_err("compact prefixes must select exactly one transaction");
    assert!(error.to_string().contains("ambiguous"));
    Ok(())
}

#[test]
fn rollback_never_substitutes_aur_for_a_local_archive() {
    use crate::core::history::TransactionType;
    for kind in [TransactionType::Remove, TransactionType::Update] {
        let mut mixed = transaction(kind, "core", Some("1.0-1"), true);
        let mut local = mixed.changes[0].clone();
        local.name = "local-widget".into();
        local.source = "LOCAL".into();
        mixed.changes.push(local);
        let error = rollback_action(&mixed).expect_err("local archive has no known AUR origin");
        assert!(error.to_string().contains("local package 'local-widget'"));
    }
}

#[test]
fn rollback_rejects_ambiguous_transaction_prefixes() {
    let mut first = transaction(
        crate::core::history::TransactionType::Install,
        "core",
        None,
        true,
    );
    first.id = "abcd1111".to_string();
    let mut second = first.clone();
    second.id = "abcd2222".to_string();

    let error = history_entry_by_prefix(&[first, second], "abcd")
        .expect_err("ambiguous prefixes must not pick an arbitrary transaction");
    assert!(error.to_string().contains("ambiguous"), "{error}");
}

#[test]
fn rollback_plan_rejects_failed_and_non_restorable_transactions() -> Result<()> {
    assert!(
        rollback_action(&transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("1.0-1"),
            false,
        ))
        .is_err()
    );
    // A pure AUR transaction needs a rebuild even with no official packages.
    assert_eq!(
        rollback_action(&transaction(
            crate::core::history::TransactionType::Update,
            "aur",
            Some("1.0-1"),
            true,
        ))?,
        RollbackAction::Restore {
            official: vec![],
            rebuild_from_aur: vec![("example".to_string(), "1.0-1".to_string())],
        }
    );
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn arch_rollback_requires_the_exact_cached_version() -> Result<()> {
    use flate2::write::GzEncoder;

    let directory = tempfile::tempdir()?;

    // Build real archives with embedded .PKGINFO (the rollback identity
    // check now fails closed when it cannot read one).
    let make_archive = |path: &std::path::Path, pkgname: &str, pkgver: &str| -> Result<()> {
        let enc = GzEncoder::new(std::fs::File::create(path)?, flate2::Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let pkginfo = format!("pkgname = {pkgname}\npkgver = {pkgver}\npkgrel = 1\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(pkginfo.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, ".PKGINFO", pkginfo.as_bytes())?;
        tar.into_inner()?.finish()?;
        Ok(())
    };

    let expected = directory.path().join("example-1.0-1-x86_64.pkg.tar.gz");
    make_archive(&expected, "example", "1.0-1")?;
    make_archive(
        &directory.path().join("example-2.0-1-x86_64.pkg.tar.gz"),
        "example",
        "2.0-1",
    )?;

    assert_eq!(
        find_cached_arch_package_in(directory.path(), "example", "1.0-1")?,
        Some(expected)
    );
    assert!(find_cached_arch_package_in(directory.path(), "example", "3.0-1")?.is_none());

    let mismatched = directory.path().join("example-4.0-1-x86_64.pkg.tar.gz");
    make_archive(&mismatched, "other", "4.0-1")?;
    let error = find_cached_arch_package_in(directory.path(), "example", "4.0-1")
        .expect_err("mismatched archive identity must fail closed");
    assert!(error.to_string().contains("claims"), "got: {error}");
    Ok(())
}

#[test]
fn status_without_backend_is_an_error() {
    let error = status_requires_backend()
        .expect_err("status with no backend must not invent a healthy zero report");
    assert!(
        error
            .to_string()
            .contains("No supported package manager backend available"),
        "got: {error}"
    );
}

#[test]
fn completion_suggestions_cannot_inject_shell_syntax() {
    // Plain identifiers, versions, paths and flags stay available.
    for accepted in [
        "node",
        "lib32-orc",
        "1.2.3",
        "@scope/pkg",
        "aur.allow_network",
        "run-tests",
        "--json",
        "tools/node/v20",
        "key=value",
    ] {
        assert!(is_safe_completion(accepted), "{accepted:?} must be allowed");
    }

    // Anything that the shell would interpret as more than a literal word
    // is dropped: this is exactly how a hostile `.nvmrc` escalated into a
    // live command line.
    for rejected in [
        "",
        "$(touch /tmp/pwned)",
        "`id`",
        "a;id",
        "a|id",
        "a&&id",
        "a$(id)",
        "a b",
        "a\nb",
        "a'b",
        "a\"b",
        "a> /etc/passwd",
        "a<b",
        "*",
        "~root",
        "a\\b",
    ] {
        assert!(
            !is_safe_completion(rejected),
            "{rejected:?} must be rejected"
        );
    }

    assert!(is_safe_completion(&"a".repeat(512)));
    assert!(!is_safe_completion(&"a".repeat(513)));
}
