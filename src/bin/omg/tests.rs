#[cfg(feature = "license")]
#[test]
fn account_token_env_error_never_displays_private_input() {
    let bad = std::env::VarError::NotUnicode("private-token-fixture".into());
    let error = super::dispatch::dashboard_token_env_error(&bad);
    assert_eq!(
        format!("{error:#}"),
        "OMG_DASHBOARD_TOKEN is not valid Unicode"
    );
    assert!(
        super::dispatch::dashboard_token_env_error(&std::env::VarError::NotPresent)
            .to_string()
            .contains("--token-stdin")
    );
}

#[test]
fn native_dnf_private_entrypoint_refuses_unmarked_requests() {
    let args = [
        "omg",
        "dnf-native",
        "--",
        "replay",
        "-y",
        "/tmp/caller-plan",
    ]
    .map(str::to_owned);
    let error = super::try_native_dnf_admission(&args, false)
        .expect("reserved native verb")
        .expect_err("unmarked call");
    assert!(error.to_string().contains("authenticated root"));
    assert!(super::try_native_dnf_admission(&["omg".into(), "update".into()], false).is_none());
}

#[test]
fn native_dnf_root_marker_requires_fixed_separator_and_validates_before_dispatch() {
    let root = omg_lib::core::privilege::is_root();
    for tail in [
        vec!["dnf-native"],
        vec!["dnf-native", "not-a-separator"],
        vec!["dnf-native", "--"],
    ] {
        let mut arguments = vec![
            "omg".to_owned(),
            omg_lib::core::privilege::ELEVATED_MARKER.to_owned(),
        ];
        arguments.extend(tail.iter().map(|argument| (*argument).to_owned()));
        let original = arguments.clone();
        let (authenticated, parent_records) =
            super::strip_internal_invocation_markers(&mut arguments, root);
        assert!(!parent_records);
        if !root {
            assert!(
                !authenticated,
                "A positional marker cannot grant root privilege"
            );
            assert_eq!(arguments, original);
            assert!(super::try_native_dnf_admission(&arguments, authenticated).is_none());
            continue;
        }
        assert!(
            authenticated,
            "Actual root must consume the reserved re-exec marker"
        );
        let error = super::try_native_dnf_admission(&arguments, authenticated)
            .expect("reserved native dispatch")
            .expect_err("Missing protocol fields must refuse before native execution");
        if tail.get(1) == Some(&"--") {
            #[cfg(not(feature = "fedora"))]
            assert!(
                error
                    .to_string()
                    .contains("does not include native DNF admission")
            );
            #[cfg(feature = "fedora")]
            assert!(
                !error.to_string().contains("authenticated root"),
                "Authenticated empty DNF arguments must reach validation, never replay"
            );
        } else {
            assert!(error.to_string().contains("fixed argument separator"));
        }
    }
}

#[test]
fn audit_exit_fixture() -> anyhow::Result<()> {
    use omg_lib::core::security::audit::{
        AuditEventType, AuditSeverity, audit_log_nonblocking, init_audit_logger,
    };
    use std::io::{Read, Write};

    let Some(outcome) = std::env::var_os("OMG_AUDIT_EXIT_FIXTURE") else {
        return Ok(());
    };
    init_audit_logger()?;
    println!("audit-ready");
    std::io::stdout().flush()?;
    std::io::stdin().read_exact(&mut [0])?;
    audit_log_nonblocking(
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "exit-fixture",
        "accepted before exit\nretained intact",
    );
    super::finish(if outcome == "success" {
        Ok(())
    } else {
        Err(anyhow::anyhow!("inert audit exit failure"))
    });
}

#[cfg(unix)]
#[tokio::test]
async fn process_exit_persists_pending_audit_on_success_and_failure() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use omg_lib::core::security::audit::AuditEntry;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio::time::{sleep, timeout};

    for (outcome, code, corrupt) in [
        ("success", 0, false),
        ("failure", 1, false),
        ("success", 0, true),
        ("failure", 1, true),
    ] {
        let directory = tempfile::tempdir()?;
        let log = directory.path().join("audit/audit.jsonl");
        if corrupt {
            std::fs::create_dir_all(log.parent().context("audit directory")?)?;
            std::fs::write(&log, b"{truncated historical event\n")?;
        }
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::audit_exit_fixture", "--nocapture"])
            .env("OMG_AUDIT_EXIT_FIXTURE", outcome)
            .env("OMG_DATA_DIR", directory.path())
            .env("OMG_NATIVE_TEST_DATA_DIR", "1")
            .env("OMG_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        timeout(Duration::from_secs(5), async {
            loop {
                let line = lines
                    .next_line()
                    .await?
                    .context("audit child exited before readiness")?;
                if line == "audit-ready" {
                    break Ok::<(), anyhow::Error>(());
                }
            }
        })
        .await??;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(log.with_extension("lock"))?;
        lock.lock()?;
        child.stdin.take().unwrap().write_all(b"1").await?;
        sleep(Duration::from_millis(200)).await;
        let exited_before_unlock = child.try_wait()?.is_some();
        lock.unlock()?;
        let status = timeout(Duration::from_secs(5), child.wait()).await??;
        assert!(
            !exited_before_unlock,
            "{outcome}: exited before accepted audit event was persisted"
        );
        let body = std::fs::read_to_string(&log)?;
        assert!(
            !body.is_empty(),
            "{outcome}: accepted audit event was lost at exit"
        );
        assert_eq!(status.code(), Some(code), "{outcome}");
        let entries = body
            .lines()
            .map(serde_json::from_str::<AuditEntry>)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(entries.len(), 1, "{outcome}");
        assert_eq!(entries[0].resource, "exit-fixture");
        assert_eq!(
            entries[0].description,
            "accepted before exit\nretained intact"
        );
        assert!(entries[0].verify(), "{outcome}: audit integrity");
        let marker = log.with_file_name("incomplete");
        assert_eq!(
            marker.exists(),
            corrupt,
            "{outcome}: recovery must preserve history loss"
        );
        if corrupt {
            let error = omg_lib::core::security::audit::ensure_complete_collection(&marker)
                .expect_err("recovered history remains incomplete");
            assert!(error.to_string().contains("incomplete"), "{error}");
            let quarantined = std::fs::read_dir(log.parent().context("audit directory")?)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|path| {
                    path.file_name().is_some_and(|name| {
                        name.to_string_lossy().starts_with("audit.jsonl.corrupt-")
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(
                quarantined.len(),
                1,
                "{outcome}: original corrupt history retained"
            );
            assert_eq!(
                std::fs::read(&quarantined[0])?,
                b"{truncated historical event\n"
            );
        }
        let logger = omg_lib::core::security::audit::AuditLogger::new_in(log)?;
        assert!(logger.verify_integrity()?.chain_valid, "{outcome}");
    }
    Ok(())
}

#[test]
fn audit_completion_keeps_operation_and_durability_failures() {
    assert!(super::complete_audit(Ok(()), Ok(())).is_ok());
    let error =
        super::complete_audit(Err(anyhow::anyhow!("operation failed")), Ok(())).unwrap_err();
    assert_eq!(error.to_string(), "operation failed");
    let error =
        super::complete_audit(Ok(()), Err(anyhow::anyhow!("writer unavailable"))).unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "Failed to flush audit events before exit: writer unavailable"
    );
    let error = super::complete_audit(
        Err(anyhow::anyhow!("operation failed")),
        Err(anyhow::anyhow!("writer unavailable")),
    )
    .unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "Failed to flush audit events before exit: writer unavailable: operation failed"
    );
}

#[test]
fn error_reporting_fixture() {
    if std::env::var_os("OMG_ERROR_REPORTING_FIXTURE").is_some() {
        super::finish(Err(anyhow::anyhow!(
            "package not found: inert error-reporting fixture"
        )));
    }
}

#[cfg(unix)]
#[test]
fn disconnected_error_output_preserves_failure_exit_status() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    for disconnected in [false, true] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::error_reporting_fixture", "--nocapture"])
            .env("OMG_ERROR_REPORTING_FIXTURE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if disconnected {
            let (writer, peer) = UnixStream::pair().unwrap();
            drop(peer);
            command.stderr(Stdio::from(OwnedFd::from(writer)));
        } else {
            command.stderr(Stdio::piped());
        }
        let output = command.output().expect("isolated error-reporting fixture");
        assert_eq!(output.status.code(), Some(1), "disconnected={disconnected}");
        if !disconnected {
            let diagnostic = String::from_utf8(output.stderr).unwrap();
            assert!(diagnostic.contains("Error: package not found: inert error-reporting fixture"));
            assert!(diagnostic.contains("Suggestion: Try: omg search"));
        }
    }
}

#[test]
fn privacy_and_consent_changes_skip_startup_and_exit_telemetry() {
    for args in [
        &["omg", "privacy"][..],
        &["omg", "privacy", "opt-out"],
        &["omg", "privacy", "opt-in"],
        #[cfg(feature = "license")]
        &["omg", "account", "status"],
        #[cfg(feature = "license")]
        &["omg", "account", "link", "--token-stdin"],
        #[cfg(feature = "license")]
        &["omg", "account", "unlink"],
        &["omg", "init"],
        &["omg", "config", "set", "telemetry.enabled", "false"],
        &["omg", "config", "set", "telemetry.enabled", "true"],
        &["omg", "config", "reset", "--yes"],
    ] {
        let cli = super::Cli::try_parse_from(args.iter().copied()).unwrap();
        assert!(!super::command_allows_telemetry(&cli.command), "{args:?}");
    }
    let cli =
        super::Cli::try_parse_from(["omg", "config", "set", "aur.enable_ccache", "true"]).unwrap();
    assert!(super::command_allows_telemetry(&cli.command));
    let defaults = super::Cli::try_parse_from(["omg", "init", "--defaults"]).unwrap();
    assert!(super::command_allows_telemetry(&defaults.command));
}

#[test]
fn privacy_commands_cannot_advertise_unimplemented_json() {
    use omg_lib::cli::PrivacyCommands;
    for command in [
        None,
        Some(PrivacyCommands::Status),
        Some(PrivacyCommands::OptOut),
        Some(PrivacyCommands::OptIn),
        Some(PrivacyCommands::Export { output: None }),
    ] {
        assert!(!super::dispatch::command_supports_json(
            &super::Commands::Privacy { command }
        ));
    }
}
#[test]
fn update_flags_preserve_cached_execution() {
    use super::dispatch::{UpdateExecution, update_execution};
    for (fast, turbo, no_sync, expected) in [
        (false, false, false, UpdateExecution::Standard),
        (false, false, true, UpdateExecution::Standard),
        (true, false, false, UpdateExecution::SyncFast),
        (true, false, true, UpdateExecution::CachedFast),
        (false, true, false, UpdateExecution::CachedFast),
        (false, true, true, UpdateExecution::CachedFast),
        (true, true, false, UpdateExecution::CachedFast),
        (true, true, true, UpdateExecution::CachedFast),
    ] {
        assert_eq!(update_execution(fast, turbo, no_sync), expected);
    }
}

#[test]
fn update_flag_validation_rejects_aur_only_fast_paths() {
    for (fast, turbo) in [(true, false), (false, true), (true, true)] {
        let error = validate_update_flags(false, false, true, fast, turbo)
            .expect_err("AUR-only must never select a system-update path");
        assert!(error.to_string().contains("system-update paths"));
    }

    validate_update_flags(true, false, true, false, false)
        .expect("AUR-only check mode must remain available");
}
use super::dispatch::validate_update_flags;
#[cfg(feature = "arch")]
use super::elevated::{execute_recorded_system_update, split_elevated_invocation};
use super::*;

#[cfg(feature = "arch")]
fn pending_update() -> Vec<omg_lib::package_managers::types::UpdateInfo> {
    vec![omg_lib::package_managers::types::UpdateInfo {
        architecture: None,
        name: "example".to_string(),
        old_version: "1.0".to_string(),
        new_version: "2.0".to_string(),
        repo: "core".to_string(),
    }]
}

#[cfg(feature = "arch")]
#[test]
fn system_update_reports_history_failure_after_mutation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("history.json");
    std::fs::create_dir(&path)?;
    let history = omg_lib::core::history::HistoryManager::new_in(path)?;
    let mut mutated = false;

    let result = execute_recorded_system_update(&history, pending_update(), || {
        mutated = true;
        Ok(())
    });

    assert!(mutated);
    let error = result.expect_err("history failure must not report complete success");
    assert!(error.to_string().contains("Package operation succeeded"));
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn system_update_preserves_both_operation_and_history_failures() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("history.json");
    std::fs::create_dir(&path)?;
    let history = omg_lib::core::history::HistoryManager::new_in(path)?;

    let error = execute_recorded_system_update(&history, pending_update(), || {
        Err(anyhow::anyhow!("transaction failed"))
    })
    .expect_err("both failures must be returned");
    let message = format!("{error:#}");
    assert!(message.contains("transaction failed"));
    assert!(message.contains("history persistence also failed"));
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn system_update_records_versions_and_preserves_operation_error() -> Result<()> {
    use omg_lib::core::history::{HistoryManager, TransactionType};

    let directory = tempfile::tempdir()?;
    let history = HistoryManager::new_in(directory.path().join("history.json"))?;
    execute_recorded_system_update(&history, pending_update(), || Ok(()))?;
    let error = execute_recorded_system_update(&history, pending_update(), || {
        Err(anyhow::anyhow!("transaction failed"))
    })
    .expect_err("operation failure must be returned");
    assert_eq!(error.to_string(), "transaction failed");

    let transactions = history.load()?;
    assert_eq!(transactions.len(), 2);
    assert!(transactions[0].success);
    assert!(!transactions[1].success);
    for transaction in transactions {
        assert_eq!(transaction.transaction_type, TransactionType::Update);
        assert_eq!(transaction.changes[0].old_version.as_deref(), Some("1.0"));
        assert_eq!(transaction.changes[0].new_version.as_deref(), Some("2.0"));
    }
    Ok(())
}

#[test]
fn removal_preview_reaches_backend_before_elevation() {
    let cli = Cli::try_parse_from(["omg", "remove", "--dry-run", "jq"]).unwrap();
    assert!(!command_requires_root(&cli.command));
}

#[test]
fn removal_dispatch_retains_the_callers_history_context() {
    let cli = Cli::try_parse_from(["omg", "remove", "jq"]).unwrap();
    assert!(!command_requires_root(&cli.command));
}

#[tokio::test]
async fn native_fedora_removal_recursive_mode_refuses_without_elevation() {
    for dry_run in [false, true] {
        let command = Commands::Remove {
            packages: vec!["jq".to_owned()],
            recursive: true,
            yes: false,
            dry_run,
        };
        assert!(!command_requires_root(&command));
        #[cfg(feature = "fedora")]
        if matches!(
            omg_lib::core::env::distro::detect_distro(),
            omg_lib::core::env::distro::Distro::Fedora
        ) {
            let error = omg_lib::cli::packages::remove(&["jq".to_owned()], true, false, dry_run)
                .await
                .expect_err("Fedora recursion must refuse before a plan or confirmation");
            assert!(
                error
                    .to_string()
                    .contains("Recursive removal is not supported")
            );
        }
    }
}

#[test]
fn native_fedora_removal_reexec_preserves_dry_run_and_validation() {
    let expected: Vec<String> = ["omg", "remove", "--dry-run", "--", "jq"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut args = expected.clone();
    args.insert(1, omg_lib::core::privilege::ELEVATED_MARKER.to_owned());
    assert_eq!(
        strip_internal_invocation_markers(&mut args, true),
        (true, false)
    );
    assert_eq!(args, expected);
    #[cfg(feature = "arch")]
    assert!(split_elevated_invocation(&args, false).is_none());
    let cli = Cli::try_parse_from(args).unwrap();
    assert!(
        matches!(&cli.command, Commands::Remove { dry_run: true, packages, .. }
            if packages == &["jq"])
    );
    validate_package_security(&cli.command).unwrap();
    #[cfg(feature = "fedora")]
    if omg_lib::package_managers::resolve_backend()
        .is_ok_and(|backend| backend == omg_lib::package_managers::Backend::Fedora)
    {
        let exact =
            Cli::try_parse_from(["omg", "remove", "--dry-run", "jq-0:1.8-1.fc44.x86_64"]).unwrap();
        validate_package_security(&exact.command).unwrap();
    }
    let invalid = Cli::try_parse_from(["omg", "remove", "--dry-run", "--", "jq;id"]).unwrap();
    assert!(validate_package_security(&invalid.command).is_err());
    for args in [["omg", "search", "jq"], ["omg", "info", "jq"]] {
        let cli = Cli::try_parse_from(args).unwrap();
        assert!(!command_requires_root(&cli.command));
    }
}

#[test]
fn dry_run_clean_never_requires_root() {
    let command = Commands::Clean {
        orphans: true,
        cache: true,
        aur: true,
        all: true,
        dry_run: true,
        yes: false,
    };
    assert!(!command_requires_root(&command));
}

#[test]
fn cleanup_and_sync_elevation_use_the_selected_backend() {
    let aur_only = Commands::Clean {
        orphans: false,
        cache: false,
        aur: true,
        all: false,
        dry_run: false,
        yes: false,
    };
    let cache = Commands::Clean {
        orphans: false,
        cache: true,
        aur: false,
        all: false,
        dry_run: false,
        yes: false,
    };
    assert!(!command_requires_root(&aur_only));
    let native_fedora = cfg!(feature = "fedora")
        && matches!(
            omg_lib::core::env::distro::detect_distro(),
            omg_lib::core::env::distro::Distro::Fedora,
        );
    let all = Commands::Clean {
        orphans: false,
        cache: false,
        aur: false,
        all: true,
        dry_run: false,
        yes: true,
    };
    let orphans = Commands::Clean {
        orphans: true,
        cache: false,
        aur: false,
        all: false,
        dry_run: false,
        yes: false,
    };
    assert!(!command_requires_root(&orphans));
    assert!(!command_requires_root(&cache));
    assert!(!command_requires_root(&all));
    assert_eq!(command_requires_root(&Commands::Sync), !native_fedora);
}
