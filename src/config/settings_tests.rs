use super::*;

#[test]
fn aur_security_profile_is_typed_and_round_trips() -> Result<()> {
    let settings: Settings = toml::from_str("[aur]\nsecurity_profile = 'hardened'\n")?;
    assert_eq!(
        serde_json::to_value(&settings)?["aur"]["security_profile"],
        "hardened"
    );
    assert!(toml::from_str::<Settings>("[aur]\nsecurity_profile = 'hardned'\n").is_err());
    Ok(())
}

#[test]
#[serial_test::serial]
fn hardened_aur_settings_refuse_incompatible_build_options() -> Result<()> {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::hardened_aur_settings_refuse_incompatible_build_options",
    ) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(
        "config::settings::tests::hardened_aur_settings_refuse_incompatible_build_options",
    ) {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let config = directory.path().join("config.toml");
    for option in [
        "",
        "build_method = 'native'",
        "build_method = 'chroot'",
        "allow_unsafe_builds = true",
        "allow_network = true",
        "review_pkgbuild = false",
        "secure_makepkg = false",
    ] {
        std::fs::write(
            &config,
            format!("[aur]\nsecurity_profile = 'hardened'\n{option}\n"),
        )
        .expect("write hardened settings fixture");
        let result = temp_env::with_var("OMG_CONFIG_DIR", Some(directory.path()), Settings::load);
        assert_eq!(result.is_ok(), option.is_empty(), "{option}: {result:?}");
    }
    Ok(())
}

#[test]
fn config_paths_check_components_instead_of_dot_substrings() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(validate_config_path(&dir.path().join("pkg..cache/output"), "pkgdest").is_ok());
    assert!(validate_config_path(&dir.path().join("cache/../escape"), "pkgdest").is_err());
    assert!(validate_config_path(Path::new("cache/../escape"), "pkgdest").is_err());
    assert!(validate_config_path(Path::new("bad\0path"), "pkgdest").is_err());
}

#[test]
fn relative_config_paths_enforce_allowed_roots_and_symlink_escape_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(
        validate_config_path_with_base(Path::new("pkg..cache/output"), dir.path(), "ccache_dir")
            .is_ok()
    );
    assert!(
        validate_config_path_with_base(Path::new("omg-output"), Path::new("/etc"), "ccache_dir")
            .is_err()
    );

    #[cfg(unix)]
    {
        let escape = dir.path().join("link_to_etc");
        std::os::unix::fs::symlink("/etc", &escape).expect("create escaping symlink");
        let err = validate_config_path_with_base(
            Path::new("link_to_etc/omg-output"),
            dir.path(),
            "ccache_dir",
        )
        .expect_err("relative symlink escaping allowed roots must be rejected");
        assert!(
            err.to_string().contains("resolves outside"),
            "unexpected error: {err:#}"
        );
    }
}

#[cfg(unix)]
#[test]
fn standard_config_path_validation_preserves_shared_directory_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    validate_config_path(directory.path(), "pkgdest").expect("warn about the shared directory");
    assert_eq!(
        std::fs::metadata(directory.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o777,
        "configuration validation must not silently chmod a user directory"
    );
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    validate_config_path(directory.path(), "pkgdest").expect("accept a private directory");
    assert_eq!(
        std::fs::metadata(directory.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "private build directories must retain their existing permissions"
    );
}

#[test]
fn config_paths_accept_missing_directory_without_creating_it() {
    let directory = tempfile::tempdir().expect("private configuration fixture");
    let path = directory.path().join("future-build-output");
    validate_config_path(&path, "pkgdest").expect("a future private output path is valid");
    assert!(
        !path.exists(),
        "configuration validation must not create the configured output directory"
    );
}

#[test]
fn config_paths_accept_the_current_home_and_reject_unrelated_roots() {
    if let Some(home) = dirs::home_dir() {
        assert!(validate_config_path(&home.join(".cache/omg"), "pkgdest").is_ok());
    }
    assert!(validate_config_path(Path::new("/etc/omg-output"), "pkgdest").is_err());
}

#[cfg(unix)]
#[test]
fn config_paths_reject_symlink_ancestor_escaping_allowed_roots() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let escape = dir.path().join("escape");
    std::os::unix::fs::symlink("/etc", &escape).expect("create escaping symlink");
    let err = validate_config_path(&escape.join("omg-output"), "pkgdest")
        .expect_err("symlink escaping allowed roots must be rejected");
    assert!(
        err.to_string().contains("resolves outside"),
        "unexpected error: {err:#}"
    );

    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink("/etc/definitely-missing-omg-target", &dangling)
        .expect("create dangling symlink");
    let err = validate_config_path(&dangling.join("omg-output"), "pkgdest")
        .expect_err("dangling symlink ancestor must be rejected");
    assert!(
        err.to_string().contains("symlink"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn telemetry_requires_explicit_opt_in() {
    assert!(!Settings::default().telemetry_enabled);
}

#[test]
fn aur_build_concurrency_defaults_to_one() {
    assert_eq!(Settings::default().aur.build_concurrency, 1);
}

#[test]
fn example_security_defaults_match_runtime_defaults() -> Result<()> {
    let example = include_str!("../../examples/config.toml")
        .lines()
        .map(|line| {
            let candidate = line.strip_prefix('#').unwrap_or(line);
            match candidate.split_once(" = ") {
                Some((
                    "telemetry_enabled"
                    | "build_method"
                    | "review_pkgbuild"
                    | "secure_makepkg"
                    | "allow_unsafe_builds",
                    _,
                )) => candidate,
                _ => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let example: Settings = toml::from_str(&example)?;
    let defaults = Settings::default();
    assert_eq!(example.telemetry_enabled, defaults.telemetry_enabled);
    assert_eq!(
        std::mem::discriminant(&example.aur.build_method),
        std::mem::discriminant(&defaults.aur.build_method)
    );
    assert_eq!(example.aur.review_pkgbuild, defaults.aur.review_pkgbuild);
    assert_eq!(example.aur.secure_makepkg, defaults.aur.secure_makepkg);
    assert_eq!(
        example.aur.allow_unsafe_builds,
        defaults.aur.allow_unsafe_builds
    );
    Ok(())
}

#[test]
#[serial_test::serial]
fn cli_review_flag_enables_pkgbuild_review() {
    Settings::reset_cli_review_pkgbuild();
    assert!(
        Settings::default().aur.review_pkgbuild,
        "PKGBUILD review is on by default"
    );
    let mut settings = Settings::default();
    settings.aur.review_pkgbuild = false;
    assert!(
        !settings
            .clone()
            .with_runtime_overrides()
            .aur
            .review_pkgbuild
    );
    Settings::enable_cli_review_pkgbuild();
    let settings = settings.with_runtime_overrides();
    Settings::reset_cli_review_pkgbuild();
    assert!(
        settings.aur.review_pkgbuild,
        "--review must keep PKGBUILD review on for this process"
    );
    assert!(
        Settings::default().aur.review_pkgbuild,
        "the process flag must not mutate Settings::default"
    );
}

#[serial_test::serial]
#[test]
fn save_refuses_to_overwrite_malformed_config() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::save_refuses_to_overwrite_malformed_config",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    temp_env::with_var("OMG_CONFIG_DIR", Some(dir.path()), || {
        let path = Settings::config_path().unwrap();
        let original = "# personal settings\n[aur\n";
        std::fs::write(&path, original).unwrap();
        assert!(Settings::default().save().is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    });
}

#[test]
fn merge_preserves_inline_aur_keys_and_trailing_comments() {
    let mut document = "telemetry_enabled = false # preference\naur = { future = 42, makeflags = '-j8' } # builds\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    let settings = Settings {
        telemetry_enabled: true,
        ..Settings::default()
    };
    settings.merge_settings(&mut document).unwrap();
    let saved = document.to_string();
    assert!(saved.contains("telemetry_enabled = true # preference"));
    assert!(saved.contains("# builds"));
    let parsed: toml::Value = toml::from_str(&saved).unwrap();
    assert_eq!(parsed["aur"]["future"].as_integer(), Some(42));
    assert!(parsed["aur"].get("makeflags").is_none());
}

/// Saving must preserve user comments and unknown keys, applying only
/// the managed fields. Serial: save() resolves the process-global
/// config path.
#[serial_test::serial]
#[test]
fn save_preserves_comments_and_unknown_keys() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::save_preserves_comments_and_unknown_keys",
    ) {
        return;
    }
    let dir = tempfile::TempDir::new().expect("isolated config dir");
    let dir_str = dir.path().to_string_lossy().into_owned();
    let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
    temp_env::with_vars(&vars, || {
        // A newer OMG may have written keys this build does not know:
        // saving must keep them. load() rejects unknown keys, so the
        // settings under test are built programmatically instead.
        std::fs::write(
            Settings::config_path().expect("config path"),
            "# my comment\ntelemetry_enabled = false\nmy_custom_key = 42\n\n[aur]\n# aur comment\nbuild_concurrency = 4\n",
        )
        .expect("seed config");
        let settings = Settings {
            telemetry_enabled: true,
            aur: AurBuildSettings {
                build_concurrency: 4,
                ..Default::default()
            },
            ..Default::default()
        };
        settings.save().expect("save");
        let content = std::fs::read_to_string(Settings::config_path().expect("config path"))
            .expect("read back");
        assert!(content.contains("# my comment"), "{content}");
        assert!(content.contains("my_custom_key = 42"), "{content}");
        assert!(content.contains("# aur comment"), "{content}");
        assert!(content.contains("telemetry_enabled = true"), "{content}");
        assert!(content.contains("build_concurrency = 4"), "{content}");
    });
}

/// Clearing an `Option` removes its key instead of leaving the old
/// value behind. Serial: save() resolves the process-global config path.
#[serial_test::serial]
#[test]
fn save_removes_cleared_option_keys() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::save_removes_cleared_option_keys",
    ) {
        return;
    }
    let dir = tempfile::TempDir::new().expect("isolated config dir");
    let dir_str = dir.path().to_string_lossy().into_owned();
    let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
    temp_env::with_vars(&vars, || {
        std::fs::write(
            Settings::config_path().expect("config path"),
            "[aur]\nmakeflags = \"-j8\"\n",
        )
        .expect("seed config");
        let mut settings = Settings::load().expect("load seeded config");
        assert_eq!(settings.aur.makeflags.as_deref(), Some("-j8"));
        settings.aur.makeflags = None;
        settings.save().expect("save");
        let content = std::fs::read_to_string(Settings::config_path().expect("config path"))
            .expect("read back");
        assert!(!content.contains("makeflags"), "{content}");
    });
}

/// The merge key lists must mirror the serialized struct: every managed
/// key is updatable, and no unknown key is ever removed.
#[test]
fn merge_key_lists_match_the_serialized_schema() {
    let table = toml::Value::try_from(Settings::default()).expect("serialize");
    let toml::Value::Table(top) = table else {
        panic!("settings must serialize to a table");
    };
    let mut top_keys: Vec<&str> = top.keys().map(String::as_str).collect();
    top_keys.sort_unstable();
    let mut expected = Settings::TOP_LEVEL_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(top_keys, expected);

    let mut everything = Settings::default();
    everything.aur.makeflags = Some("-j1".to_string());
    everything.aur.pkgdest = Some(PathBuf::from("/tmp/pkg"));
    everything.aur.srcdest = Some(PathBuf::from("/tmp/src"));
    everything.aur.ccache_dir = Some(PathBuf::from("/tmp/ccache"));
    everything.aur.sccache_dir = Some(PathBuf::from("/tmp/sccache"));
    let table = toml::Value::try_from(&everything).expect("serialize");
    let toml::Value::Table(top) = table else {
        panic!("settings must serialize to a table");
    };
    let toml::Value::Table(aur) = &top["aur"] else {
        panic!("aur must serialize to a table");
    };
    let mut aur_keys: Vec<&str> = aur.keys().map(String::as_str).collect();
    aur_keys.sort_unstable();
    let mut expected = Settings::AUR_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(aur_keys, expected);
}

#[test]
fn serialized_settings_do_not_freeze_environment_resolved_paths() {
    let settings = Settings::default();
    let serialized = toml::to_string(&settings).expect("serialize settings");

    for obsolete in [
        "data_dir",
        "socket_path",
        "shims_enabled",
        "default_shell",
        "auto_update",
    ] {
        assert!(!serialized.contains(obsolete), "{serialized}");
    }
}

#[test]
fn legacy_persisted_paths_are_ignored_on_read() {
    let parsed: Settings = toml::from_str(
        r#"
            data_dir = "/stale/data"
            socket_path = "/stale/socket"
            shims_enabled = true
            default_shell = "fish"
            auto_update = true
        "#,
    )
    .expect("legacy config remains readable");

    assert_eq!(parsed.data_dir, paths::data_dir());
    assert_eq!(parsed.socket_path, paths::socket_path());
}

#[serial_test::serial]
#[test]
fn legacy_security_settings_fail_closed_and_preserve_existing_configuration() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::legacy_security_settings_fail_closed_and_preserve_existing_configuration",
    ) {
        return;
    }
    let dir = tempfile::TempDir::new().expect("isolated config dir");
    temp_env::with_var("OMG_CONFIG_DIR", Some(dir.path()), || {
        let config_path = Settings::config_path().unwrap();
        let policy_path = dir.path().join("policy.toml");
        let policy = "allow_aur = true\n";
        std::fs::write(&policy_path, policy).unwrap();
        for content in [
            "[security]\nallow_aur = false\n",
            "[security]\nminimum_grade = 'community'\n",
            "security = true\n",
        ] {
            std::fs::write(&config_path, content).unwrap();
            let error = Settings::load().expect_err("populated legacy security must fail");
            assert!(
                format!("{error:#}").contains("Manually migrate"),
                "{error:#}"
            );
            assert!(crate::core::security::SecurityPolicy::load_default().is_err());
            assert_eq!(std::fs::read_to_string(&config_path).unwrap(), content);
            assert_eq!(std::fs::read_to_string(&policy_path).unwrap(), policy);
        }
        std::fs::write(&config_path, "[security]\n[aur]\nreview_pkgbuild = true\n").unwrap();
        assert!(Settings::load().unwrap().aur.review_pkgbuild);
    });
}

/// A missing env-pointed config dir falls back to defaults (with a warn
/// on stderr via tracing). Serial: load() resolves the process-global
/// config path.
#[serial_test::serial]
#[test]
fn config_missing_env_dir_loads_defaults() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::config_missing_env_dir_loads_defaults",
    ) {
        return;
    }
    let missing = std::env::temp_dir().join("omg-missing-config-dir-probe");
    let _ = std::fs::remove_dir_all(&missing);
    let dir_str = missing.to_string_lossy().into_owned();
    assert!(!missing.exists());
    let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
    temp_env::with_vars(&vars, || {
        let loaded = Settings::load().expect("missing env dir must load defaults");
        assert_eq!(
            format!("{loaded:?}"),
            format!("{:?}", Settings::default().with_runtime_overrides())
        );
    });
}

/// Direct-TOML edits must face the same MAKEFLAGS allowlist as the
/// `omg config set` CLI. Serial: load() resolves the process-global
/// config path.
#[serial_test::serial]
#[test]
fn load_rejects_poisoned_makeflags() {
    if Settings::rerun_test_unprivileged("config::settings::tests::load_rejects_poisoned_makeflags")
    {
        return;
    }
    let dir = tempfile::TempDir::new().expect("isolated config dir");
    let dir_str = dir.path().to_string_lossy().into_owned();
    let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
    temp_env::with_vars(&vars, || {
        std::fs::write(
            Settings::config_path().expect("config path"),
            "[aur]\nmakeflags = \"-j8; rm -rf ~\"\n",
        )
        .expect("seed config");
        let error = Settings::load().expect_err("poisoned MAKEFLAGS must fail closed");
        assert!(error.to_string().contains("Invalid MAKEFLAGS"), "{error:?}");
    });
}

/// Extreme concurrency values must still load: the deliberate contract
/// (see `build_concurrency_clamps_configured_zero_to_one` in
/// tests/coverage_1.rs) clamps at the consumer instead of failing the
/// whole config. Serial: load() resolves the process-global path.
#[serial_test::serial]
#[test]
fn load_tolerates_extreme_concurrency_for_consumer_clamping() {
    if Settings::rerun_test_unprivileged(
        "config::settings::tests::load_tolerates_extreme_concurrency_for_consumer_clamping",
    ) {
        return;
    }
    for contents in [
        "[aur]\nbuild_concurrency = 0\n",
        "[aur]\nbuild_concurrency = 1000000\n",
    ] {
        let dir = tempfile::TempDir::new().expect("isolated config dir");
        let dir_str = dir.path().to_string_lossy().into_owned();
        let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
        temp_env::with_vars(&vars, || {
            std::fs::write(Settings::config_path().expect("config path"), contents)
                .expect("seed config");
            Settings::load().expect("extreme concurrency must load; consumers clamp");
        });
    }
}

/// Boundary values the CLI accepts must also load from TOML.
#[serial_test::serial]
#[test]
fn load_accepts_valid_hardening_values() {
    const NAME: &str = "config::settings::tests::load_accepts_valid_hardening_values";
    if crate::core::testing::run_isolated_test(NAME) || Settings::rerun_test_unprivileged(NAME) {
        return;
    }
    let dir = tempfile::TempDir::new().expect("isolated config dir");
    let dir_str = dir.path().to_string_lossy().into_owned();
    let vars: Vec<(&str, Option<&str>)> = vec![("OMG_CONFIG_DIR", Some(dir_str.as_str()))];
    temp_env::with_vars(&vars, || {
        std::fs::write(
            Settings::config_path().expect("config path"),
            "[aur]\nbuild_concurrency = 8\nmakeflags = \"-j8\"\n",
        )
        .expect("seed config");
        let settings = Settings::load().expect("valid values must load");
        assert_eq!(settings.aur.build_concurrency, 8);
        assert_eq!(settings.aur.makeflags.as_deref(), Some("-j8"));
    });
}

/// Unit coverage for the shared allowlist (also enforced by load()).
#[test]
fn makeflags_allowlist_rejects_shell_metacharacters() {
    for valid in ["-j8", "-j 8", "V=1", "a,b.c"] {
        validate_makeflags(valid)
            .unwrap_or_else(|error| panic!("allowlist must accept {valid}: {error:?}"));
    }
    for poisoned in [
        "$(reboot)",
        "a;b",
        "`id`",
        "a|b",
        "a&b",
        "a>b",
        "$HOME/x",
        "a'b",
    ] {
        assert!(
            validate_makeflags(poisoned).is_err(),
            "allowlist must reject {poisoned}"
        );
    }
}

#[cfg(unix)]
#[serial_test::serial]
#[test]
fn load_rejects_dangling_config_symlink() {
    const NAME: &str = "config::settings::tests::load_rejects_dangling_config_symlink";
    if Settings::rerun_test_unprivileged(NAME) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private temp dir");
    }
    let cfg_dir = dir.path().join("omg");
    std::fs::create_dir_all(&cfg_dir).expect("create config dir");
    let dangling = cfg_dir.join("config.toml");
    std::os::unix::fs::symlink(dir.path().join("nonexistent.toml"), &dangling)
        .expect("create dangling symlink");
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(cfg_dir.as_os_str())),
            ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some("1".as_ref())),
            ("XDG_CONFIG_HOME", Some(dir.path().as_os_str())),
        ],
        || {
            let err = Settings::load().expect_err("dangling symlink must be rejected");
            assert!(err.to_string().contains("symlink"), "got: {err:#}");
        },
    );

    let blocked_dir = tempfile::tempdir().expect("blocked temp dir");
    let blocked_file = blocked_dir.path().join("omg");
    std::fs::write(&blocked_file, b"not a directory").expect("write blocking file");
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(blocked_file.as_os_str())),
            ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
            ("OMG_NATIVE_TEST_DATA_DIR", Some("1".as_ref())),
            ("XDG_CONFIG_HOME", Some(blocked_dir.path().as_os_str())),
        ],
        || {
            let err = Settings::load().expect_err("non-directory parent must fail stat");
            assert!(
                err.to_string().contains("Failed to stat config"),
                "got: {err:#}"
            );
        },
    );
}

#[test]
fn validate_known_keys_accepts_multiple_legacy_keys_and_returns_parsed_table() {
    let table =
        Settings::validate_known_keys("cache = {}\nauto_update = true\ntelemetry_enabled = true\n")
            .expect("multiple legacy keys must be accepted");
    let settings: Settings = toml::Value::Table(table)
        .try_into()
        .expect("deserialize from validated table");
    assert!(settings.telemetry_enabled);
}

#[test]
fn canonicalize_deepest_ancestor_and_read_config_error_paths() {
    let missing_rel = Path::new("nonexistent_omg_relative_dir");
    assert_eq!(
        canonicalize_deepest_ancestor(missing_rel, "pkgdest").expect("relative fallback"),
        missing_rel
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let regular_file = dir.path().join("not_a_dir");
    std::fs::write(&regular_file, b"file").expect("write file");
    assert!(validate_config_path(&regular_file.join("child"), "pkgdest").is_err());

    // Directory is rejected as a non-regular config file.
    assert!(Settings::read_config_file(dir.path()).is_err());

    // Oversized config file (> MAX_CONFIG_SIZE) is rejected.
    let huge = dir.path().join("huge.toml");
    std::fs::write(&huge, vec![b' '; (MAX_CONFIG_SIZE + 1) as usize]).expect("write huge");
    assert!(Settings::read_config_file(&huge).is_err());
}

#[cfg(unix)]
#[test]
fn write_lock_rejects_fifo_and_save_rejects_oversized_serialized_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fifo = dir.path().join("config.lock");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .expect("create fifo");
    assert!(Settings::write_lock_at(&fifo).is_err());

    // Existing valid config at MAX_CONFIG_SIZE bytes grows past limit on merge.
    let config = dir.path().join("config.toml");
    let mut comment = vec![b'#'; MAX_CONFIG_SIZE as usize];
    comment[MAX_CONFIG_SIZE as usize - 1] = b'\n';
    std::fs::write(&config, comment).expect("write near-limit config");
    assert!(Settings::default().save_to(&config).is_err());
}
