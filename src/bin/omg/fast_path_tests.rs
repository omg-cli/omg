use super::direct_root_warning_required;
use super::fast::{
    FastCounter, configure_fast_path_output, has_json_flag, info_package_from_fast_args,
    parse_fast_counter_cmd, parse_fast_hook_env_shell, parse_fast_list_tail, root_help_selection,
    try_fast_completions, try_fast_explicit_count, try_fast_hooks,
};

#[cfg(feature = "arch")]
use super::{elevated::split_elevated_invocation, strip_internal_invocation_markers};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(std::string::ToString::to_string).collect()
}

#[test]
fn verbose_info_stays_on_the_fast_path() {
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "info", "fd"])),
        Some("fd")
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "info", "-v", "fd"])),
        Some("fd")
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "-v", "info", "fd"])),
        Some("fd")
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "info", "fd", "--verbose"])),
        Some("fd")
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "-vv", "info", "fd"])),
        Some("fd")
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "--json", "info", "fd"])),
        None
    );
    assert_eq!(
        info_package_from_fast_args(&args(&["omg", "info", "-v"])),
        None
    );
}

#[test]
fn info_fast_path_never_discards_a_lone_dash() {
    use clap::Parser;
    for input in [["omg", "info", "-", "fd"], ["omg", "info", "fd", "-"]] {
        assert!(super::Cli::try_parse_from(input).is_err());
        assert_eq!(info_package_from_fast_args(&args(&input)), None);
    }
}

#[test]
fn info_fast_path_defers_duplicate_quiet_flags_to_clap() {
    for flags in [
        vec!["-q", "-q"],
        vec!["-qq"],
        vec!["--quiet", "-q"],
        vec!["-vqvq"],
    ] {
        let mut invocation = args(&["omg", "info", "bash"]);
        invocation.extend(args(&flags));
        assert_eq!(
            info_package_from_fast_args(&invocation),
            None,
            "{invocation:?}"
        );
    }
    for flag in ["-q", "--quiet", "-vvq", "-qvv"] {
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "info", "bash", flag])),
            Some("bash")
        );
    }
}

#[test]
fn direct_root_warning_excludes_internal_reexec_and_metadata_commands() {
    assert!(direct_root_warning_required(
        &args(&["omg", "sync"]),
        true,
        false
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "sync"]),
        true,
        true
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "sync"]),
        false,
        false
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "--help"]),
        true,
        false
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "--version"]),
        true,
        false
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "--json", "sync"]),
        true,
        false
    ));
    assert!(!direct_root_warning_required(
        &args(&["omg", "--quiet", "sync"]),
        true,
        false
    ));
}

#[test]
fn prompt_counter_commands_stay_on_the_fast_path() {
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "ec"])),
        Some(FastCounter::Explicit)
    );
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "tc"])),
        Some(FastCounter::Total)
    );
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "oc"])),
        Some(FastCounter::Orphan)
    );
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "uc"])),
        Some(FastCounter::Updates)
    );
    assert_eq!(parse_fast_counter_cmd(&args(&["omg", "explicit"])), None);
    assert_eq!(parse_fast_counter_cmd(&args(&["omg", "ec", "extra"])), None);
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "ec", "--help"])),
        None
    );
    assert_eq!(
        parse_fast_counter_cmd(&args(&["omg", "--json", "ec"])),
        None
    );
}

#[cfg(feature = "arch")]
#[test]
fn elevated_local_archive_requires_parent_validated_consent() {
    let argv = args(&[
        "omg",
        "install",
        "--",
        "/var/cache/pkg/example-1.0-1-x86_64.pkg.tar.zst",
    ]);
    assert!(
        split_elevated_invocation(&argv, false).is_none(),
        "unowned local archives must use normal CLI consent validation"
    );
    assert_eq!(
        split_elevated_invocation(&argv, true),
        Some(("install", &argv[3..]))
    );
}

#[cfg(feature = "arch")]
#[test]
fn parent_history_marker_is_accepted_only_inside_root_reexec_protocol() {
    let mut internal = args(&[
        "omg",
        omg_lib::core::privilege::ELEVATED_MARKER,
        omg_lib::core::privilege::FLOW_PARENT_RECORDS,
        "install",
        "--",
        "ripgrep",
    ]);
    assert_eq!(
        strip_internal_invocation_markers(&mut internal, true),
        (true, true)
    );
    assert_eq!(internal, args(&["omg", "install", "--", "ripgrep"]));

    let mut direct = args(&[
        "omg",
        "install",
        "--",
        "ripgrep",
        omg_lib::core::privilege::FLOW_PARENT_RECORDS,
    ]);
    let original = direct.clone();
    assert_eq!(
        strip_internal_invocation_markers(&mut direct, true),
        (false, false)
    );
    assert_eq!(
        direct, original,
        "direct root argv must not gain protocol authority"
    );

    let mut non_root = args(&[
        "omg",
        omg_lib::core::privilege::ELEVATED_MARKER,
        omg_lib::core::privilege::FLOW_PARENT_RECORDS,
        "install",
    ]);
    let original = non_root.clone();
    assert_eq!(
        strip_internal_invocation_markers(&mut non_root, false),
        (false, false)
    );
    assert_eq!(non_root, original);
}

#[cfg(feature = "arch")]
#[test]
fn elevated_flags_after_separator_fall_through_to_clap() {
    // Regression for the blocker: `update -- --check` previously discarded
    // the flag tokens and force-ran a full system upgrade.
    assert!(
        split_elevated_invocation(&args(&["omg", "update", "--", "--check"]), true).is_none(),
        "check-only update must not take the transaction fast path"
    );
    assert!(
        split_elevated_invocation(&args(&["omg", "update", "--", "--dry-run"]), true).is_none(),
        "dry-run must not perform a real upgrade"
    );
    assert!(
        split_elevated_invocation(&args(&["omg", "install", "--", "-y", "ripgrep"]), true)
            .is_none(),
        "flag-looking package tokens must defer to clap"
    );
}

#[cfg(feature = "arch")]
#[test]
fn elevated_package_lists_require_the_exact_internal_shape() {
    assert!(
        split_elevated_invocation(
            &args(&["omg", "install", "extra", "--", "ripgrep", "jq"]),
            true
        )
        .is_none(),
        "pre-separator packages must fall through instead of disappearing"
    );
    let argv = args(&["omg", "install", "--", "ripgrep", "jq"]);
    let parsed = split_elevated_invocation(&argv, true)
        .map(|(command, packages)| (command, packages.to_vec()));
    assert_eq!(
        parsed,
        Some(("install", vec!["ripgrep".to_string(), "jq".to_string()]))
    );
}

#[cfg(feature = "arch")]
#[test]
fn elevated_invocations_without_separator_or_command_are_rejected() {
    assert!(split_elevated_invocation(&args(&["omg"]), true).is_none());
    assert!(split_elevated_invocation(&args(&["omg", "update"]), true).is_none());
    assert!(split_elevated_invocation(&args(&["--", "update"]), true).is_none());
    assert!(split_elevated_invocation(&args(&["omg", "--", "update"]), true).is_none());
    // `update --` with no trailing tokens stays on the fast path (empty
    // package list), matching the original elevated behavior.
    let argv = args(&["omg", "update", "--"]);
    let parsed =
        split_elevated_invocation(&argv, false).map(|(command, pkgs)| (command, pkgs.to_vec()));
    assert_eq!(parsed, Some(("update", Vec::new())));
}

#[cfg(feature = "arch")]
#[test]
fn unowned_elevated_mutations_defer_to_full_history_owner() {
    for command in ["remove", "install", "install-plan"] {
        let argv = args(&["omg", command, "--", "ripgrep"]);
        assert!(
            split_elevated_invocation(&argv, false).is_none(),
            "unowned {command} must use the normal history owner"
        );
        assert_eq!(
            split_elevated_invocation(&argv, true),
            Some((command, &argv[3..]))
        );
    }
    for command in ["update", "upgrade", "fullupdate", "turboupdate", "sync"] {
        let argv = args(&["omg", command, "--"]);
        assert_eq!(
            split_elevated_invocation(&argv, false),
            Some((command, &argv[3..]))
        );
    }
}

#[cfg(feature = "arch")]
#[test]
fn private_install_plan_rejects_missing_or_invalid_descriptors() {
    for argv in [
        args(&["omg", "install-plan", "--"]),
        args(&["omg", "install-plan", "--", "invalid"]),
        args(&["omg", "install-plan", "--", "invalid", "extra"]),
        args(&["omg", "omarchy-native", "--"]),
        args(&["omg", "omarchy-native", "--", "cache-prune"]),
        args(&[
            "omg",
            "omarchy-native",
            "--",
            "cache-prune",
            "attended",
            "extra",
        ]),
        args(&["omg", "omarchy-native", "--", "invalid", "attended"]),
        args(&["omg", "omarchy-native", "--", "cache-prune", "invalid"]),
    ] {
        let result = super::elevated::try_fast_elevated(&argv, true, true);
        if omg_lib::core::privilege::is_root() {
            assert!(result.expect("private protocol dispatch").is_err());
        } else {
            assert!(
                result.is_none(),
                "unprivileged callers cannot dispatch root operations"
            );
        }
    }
}

#[test]
fn fast_search_defers_non_simple_requests_to_clap() {
    for tail in [
        &["--json"][..],
        &["--detailed"],
        &["--limit"],
        &["--limit", "invalid"],
        &["--limit=2", "--limit", "1"],
        &["extra"],
        &["--help"],
    ] {
        let mut argv = args(&["omg", "search", "apt"]);
        argv.extend(args(tail));
        assert_eq!(super::fast::try_fast_search(&argv), None, "{argv:?}");
    }
}

#[test]
fn malformed_fast_path_tails_defer_to_clap() {
    assert!(!try_fast_explicit_count(&args(&[
        "omg", "explicit", "extra", "--count",
    ])));
    assert!(
        !try_fast_completions(&args(&["omg", "completions", "bash", "--stdout", "extra",]))
            .expect("fast completion parser")
    );
    for argv in [
        vec!["omg", "hook-env", "bash"],
        vec!["omg", "hook-env", "bash", "extra"],
        vec!["omg", "hook-env", "-s"],
        vec!["omg", "hook-env", "-s", "-v"],
        vec!["omg", "hook-env", "-s", "zsh", "extra"],
        vec!["omg", "hook-env", "--shell="],
        vec!["omg", "hook-env", "--shell=powershell"],
    ] {
        assert!(
            !try_fast_hooks(&args(&argv)),
            "unexpected fast hook dispatch for {argv:?}"
        );
    }
}

#[test]
fn mixed_case_shell_names_reach_clap_before_hook_or_completion_dispatch() -> anyhow::Result<()> {
    use clap::Parser;

    for input in [
        &["omg", "hook", "FiSh"][..],
        &["omg", "hook-env", "--shell=ZSH"],
        &["omg", "hook-env", "-s", "Bash"],
        &["omg", "completions", "BASH", "--stdout"],
    ] {
        let argv = args(input);
        assert!(super::Cli::try_parse_from(&argv).is_err());
        assert!(!try_fast_hooks(&argv));
        assert!(!try_fast_completions(&argv)?);
    }
    Ok(())
}

#[test]
fn hook_env_fast_path_matches_args_hook_env_flags() {
    assert_eq!(parse_fast_hook_env_shell(&args_or_panic(&[])), Some("zsh"));
    assert_eq!(
        parse_fast_hook_env_shell(&args_or_panic(&["-s", "bash"])),
        Some("bash")
    );
    assert_eq!(
        parse_fast_hook_env_shell(&args_or_panic(&["--shell", "fish"])),
        Some("fish")
    );
    assert_eq!(
        parse_fast_hook_env_shell(&args_or_panic(&["--shell=zsh"])),
        Some("zsh")
    );
    assert_eq!(parse_fast_hook_env_shell(&args_or_panic(&["bash"])), None);
    assert_eq!(
        parse_fast_hook_env_shell(&args_or_panic(&["-s", "--verbose"])),
        None
    );
    assert_eq!(
        parse_fast_hook_env_shell(&args_or_panic(&["-s", "bash", "--quiet"])),
        None
    );
    assert!(try_fast_hooks(&args(&["omg", "hook-env"])));
    assert!(try_fast_hooks(&args(&["omg", "hook-env", "-s", "zsh"])));
    assert!(try_fast_hooks(&args(&[
        "omg", "hook-env", "--shell", "bash"
    ])));
    assert!(try_fast_hooks(&args(&["omg", "hook-env", "--shell=fish"])));
}

#[test]
fn list_tail_parses_runtime_and_json_flag() {
    let args = args_or_panic(&["node"]);
    assert_eq!(parse_fast_list_tail(&args), Some((Some("node"), false)));

    let args = args_or_panic(&[]);
    assert_eq!(parse_fast_list_tail(&args), Some((None, false)));
}

#[test]
fn list_json_flag_is_detected_instead_of_breaking_the_fast_path() {
    // Regression: `omg list --json` previously rendered human output.
    let args = args_or_panic(&["--json"]);
    assert_eq!(parse_fast_list_tail(&args), Some((None, true)));

    let args = args_or_panic(&["python", "--json"]);
    assert_eq!(parse_fast_list_tail(&args), Some((Some("python"), true)));
}

#[test]
fn list_unknown_flags_and_extra_positionals_defer_to_clap() {
    assert_eq!(parse_fast_list_tail(&args_or_panic(&["--jsonx"])), None);
    assert_eq!(
        parse_fast_list_tail(&args_or_panic(&["node", "python"])),
        None
    );
    for tail in [
        vec!["--json", "--json"],
        vec!["--json", "node", "--json"],
        vec!["node", "--json", "--json"],
    ] {
        assert_eq!(parse_fast_list_tail(&args_or_panic(&tail)), None);
    }
}

#[test]
fn json_flag_detector_matches_global_long_flag_only() {
    assert!(has_json_flag(&args_or_panic(&[
        "explicit", "--count", "--json"
    ])));
    assert!(!has_json_flag(&args_or_panic(&["explicit", "--count"])));
    for token in ["--jsonx", "--json=1", "-j"] {
        assert!(
            !has_json_flag(&args_or_panic(&["explicit", "--count", token])),
            "{token} is not the global --json flag"
        );
    }
}

#[test]
#[serial_test::serial]
fn fast_path_json_flag_implies_quiet_output() {
    use omg_lib::cli::modern_ui::{OutputMode, configure_output, output_mode};

    // Regression: `omg --json <cmd>` rendered with the normal policy on
    // the fast path, so human chrome could share stdout with the JSON
    // payload. Threading `--json` as quiet keeps stdout pure-JSON while
    // diagnostics stay on stderr, on both the normal and the sudo
    // re-exec path (the elevation payload preserves argv verbatim).
    configure_fast_path_output(&args(&["omg", "--json", "list"]));
    assert_eq!(output_mode(), OutputMode::Quiet);
    configure_fast_path_output(&args(&["omg", "list", "--json"]));
    assert_eq!(output_mode(), OutputMode::Quiet);

    // A `--json` token after `--` is a package name, not the global flag.
    configure_fast_path_output(&args(&["omg", "install", "--", "--json"]));
    assert_ne!(output_mode(), OutputMode::Quiet);

    // No flag: policy unchanged from a plain configure_output call.
    configure_output(0, false);
    let baseline = output_mode();
    configure_fast_path_output(&args(&["omg", "list"]));
    assert_eq!(output_mode(), baseline);
    configure_output(0, false);
}

#[test]
fn root_help_selection_rejects_subcommand_scoped_flags() {
    assert_eq!(
        root_help_selection(&args_or_panic(&["omg", "--help", "--all-commands"])),
        Some(true)
    );
    assert_eq!(
        root_help_selection(&args_or_panic(&["omg", "help"])),
        Some(false)
    );
    assert_eq!(
        root_help_selection(&args_or_panic(&["omg", "clean", "--all"])),
        None
    );
    assert_eq!(
        root_help_selection(&args_or_panic(&["omg", "completions", "bash", "--help"])),
        None
    );
}

fn args_or_panic(list: &[&str]) -> Vec<String> {
    list.iter().map(std::string::ToString::to_string).collect()
}
