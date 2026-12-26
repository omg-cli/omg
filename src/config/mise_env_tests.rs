use super::*;

#[test]
fn mise_config_reads_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mise.toml");
    std::fs::write(&path, "#".repeat(1024 * 1024 + 1)).unwrap();
    assert!(load_mise_env_chain(dir.path(), &HashMap::new()).is_err());
    std::fs::write(&path, "[env]\nLEGITIMATE = 'preserved'\n").unwrap();
    let env = load_mise_env_chain(dir.path(), &HashMap::new()).unwrap();
    assert_eq!(env.set, [("LEGITIMATE".into(), "preserved".into())]);
}

#[cfg(unix)]
#[test]
fn bounded_reader_rejects_fifo_without_a_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pipe.env");
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(read_bounded_regular_file(&path).is_err()).unwrap();
    });
    assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
}

/// Env-file reads reachable from completion and shell hooks must reject
/// special files (hang/stream-forever vectors) before opening them.
#[cfg(unix)]
#[test]
fn env_file_reads_reject_special_files() {
    let dir = tempfile::tempdir().expect("temp directory");

    // Symlinks are rejected outright.
    std::os::unix::fs::symlink("/etc/passwd", dir.path().join("linked.env"))
        .expect("symlink fixture");
    let error = read_bounded_regular_file(&dir.path().join("linked.env"))
        .expect_err("symlinked env files must be rejected");
    assert!(error.to_string().contains("not a regular file"), "{error}");

    // A directory passes open() but is not a regular file.
    let error =
        read_bounded_regular_file(dir.path()).expect_err("directory env files must be rejected");
    assert!(error.to_string().contains("not a regular file"), "{error}");

    // Character devices (e.g. /dev/zero via an absolute directive)
    // stream forever; they are not regular files.
    let error = read_bounded_regular_file(Path::new("/dev/zero"))
        .expect_err("device files must be rejected");
    assert!(error.to_string().contains("not a regular file"), "{error}");
}

/// Env-file reads must stay bounded even when a file lies about (or
/// outgrows) its reported size.
#[test]
fn env_file_reads_are_bounded() {
    let dir = tempfile::tempdir().expect("temp directory");
    let path = dir.path().join("fat.env");
    let oversized = "KEY=0123456789\n".repeat(100_000); // ~1.3 MiB
    std::fs::write(&path, oversized).expect("oversized fixture");

    let error = read_bounded_regular_file(&path).expect_err("oversized env files must be rejected");
    assert!(error.to_string().contains("refusing to load"), "{error}");

    // A normal file still loads.
    std::fs::write(&path, "A=1\n").expect("valid fixture");
    let content = read_bounded_regular_file(&path).expect("valid env file loads");
    assert_eq!(content.as_deref(), Some("A=1\n"));

    // Missing files stay `Ok(None)` for caller policy.
    assert_eq!(
        read_bounded_regular_file(&dir.path().join("missing.env")).expect("missing is None"),
        None
    );
}

fn base(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

fn parse_env(toml_text: &str, root: &Path) -> MiseEnv {
    let document: toml::Value = toml::from_str(toml_text).expect("test TOML parses");
    parse_mise_env(&document, root).expect("test [env] parses")
}

fn resolve_text(toml_text: &str, base_map: &HashMap<String, String>) -> ResolvedEnv {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let parsed = parse_env(toml_text, dir.path());
    resolve_one(
        &parsed,
        &[],
        base_map,
        dir.path(),
        &parsed.redactions,
        false,
    )
    .expect("test resolve succeeds")
}

fn get(resolved: &ResolvedEnv, name: &str) -> Option<String> {
    resolved
        .set
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

#[test]
fn plain_string_int_and_unset() {
    let resolved = resolve_text("[env]\nA = \"1\"\nB = 42\nC = false\n", &base(&[]));
    assert_eq!(get(&resolved, "A").as_deref(), Some("1"));
    assert_eq!(get(&resolved, "B").as_deref(), Some("42"));
    assert!(resolved.unset.contains(&"C".to_string()));
}

#[test]
fn invalid_names_and_options_rejected() {
    assert!(parse_entry("BAD-NAME", &toml::Value::String("x".into())).is_err());
    assert!(parse_entry("", &toml::Value::String("x".into())).is_err());
    assert!(parse_entry("9LIVES", &toml::Value::String("x".into())).is_err());
    let table: toml::Value = toml::from_str("key = { bogus = 1 }").expect("toml");
    let spec = table.get("key").expect("key");
    assert!(parse_entry("KEY", spec).is_err());
}

#[test]
fn default_fills_only_gaps() {
    let empty = base(&[]);
    let present = base(&[("MODE", "prod")]);
    let blank = base(&[("MODE", "")]);
    let text = "[env]\nMODE = { default = \"dev\" }\n";
    assert_eq!(
        get(&resolve_text(text, &empty), "MODE").as_deref(),
        Some("dev")
    );
    assert_eq!(
        get(&resolve_text(text, &present), "MODE").as_deref(),
        Some("prod")
    );
    assert_eq!(
        get(&resolve_text(text, &blank), "MODE").as_deref(),
        Some("dev")
    );
}

#[test]
fn required_fails_when_missing_and_passes_when_present() {
    let text = "[env]\nTOKEN = { required = true }\n";
    let empty = base(&[]);
    let dir = tempfile::TempDir::new().expect("tempdir");
    let parsed = parse_env(text, dir.path());
    assert!(resolve_one(&parsed, &[], &empty, dir.path(), &[], false).is_err());
    let filled = resolve_text(text, &base(&[("TOKEN", "s3cret")]));
    assert_eq!(get(&filled, "TOKEN").as_deref(), Some("s3cret"));
}

#[test]
fn templates_expand_from_base_and_earlier_entries() {
    let text =
        "[env]\nROOT = \"/opt/app\"\nBIN = \"{{env.ROOT}}/bin\"\nHOME_BIN = \"{{env.HOME}}/bin\"\n";
    let resolved = resolve_text(text, &base(&[("HOME", "/root")]));
    assert_eq!(get(&resolved, "BIN").as_deref(), Some("/opt/app/bin"));
    assert_eq!(get(&resolved, "HOME_BIN").as_deref(), Some("/root/bin"));
}

#[test]
fn unknown_and_unclosed_templates_fail() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    for text in [
        "[env]\nA = \"{{tools.node.version}}\"\n",
        "[env]\nA = \"{{env.MISSING_VAR_XYZ}}\"\n",
        "[env]\nA = \"prefix {{env.HOME\"\n",
    ] {
        let parsed = parse_env(text, dir.path());
        assert!(
            resolve_one(&parsed, &[], &base(&[]), dir.path(), &[], false).is_err(),
            "must fail: {text}"
        );
    }
}

#[test]
fn dotenv_parsing_quotes_comments_export() {
    let path = PathBuf::from("test.env");
    let pairs = parse_dotenv(
        "# comment\nexport A=1\nB=\"two words\"\nC='three'\nD=four # trailing\nE=\n",
        &path,
    )
    .expect("dotenv parses");
    let map: HashMap<&str, &str> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(map["A"], "1");
    assert_eq!(map["B"], "two words");
    assert_eq!(map["C"], "three");
    assert_eq!(map["D"], "four");
    assert_eq!(map["E"], "");
    assert!(parse_dotenv("NO_EQUALS_HERE\n", &path).is_err());
}

#[test]
fn dotenv_preserves_literal_hashes_and_handles_whitespace_before_comments() {
    let pairs = parse_dotenv(
        "A='a # b' # comment\nB=#literal\t# comment\nC= # comment\nD=\"a\\\" # b\"",
        Path::new(".env"),
    )
    .unwrap();
    assert_eq!(
        pairs,
        [
            ("A".into(), "a # b".into()),
            ("B".into(), "#literal".into()),
            ("C".into(), String::new()),
            ("D".into(), "a\\\" # b".into()),
        ]
    );
}

#[test]
fn malformed_dotenv_quotes_fail_without_echoing_the_value() {
    for value in ["'private", "\"private # comment", "'private'junk"] {
        let error = parse_dotenv(&format!("OK=1\nTOKEN={value}"), Path::new("vars.env"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("line 2 in vars.env"), "{error}");
        assert!(!error.contains("private"));
    }
}

#[test]
fn rejected_env_values_do_not_appear_in_diagnostics() {
    for value in ["private{{", "{{ private }}", "{{ env.private }}"] {
        let error = expand_templates(value, &|_| None).unwrap_err();
        assert!(!format!("{error:#}").contains("private"));
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("vars.json", r#"{"TOKEN":["private"]}"#),
        ("vars.toml", "TOKEN = ['private']"),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        let error = load_env_file(&EnvFileDirective {
            path,
            redact: true,
            tools_phase: false,
            expand: false,
        })
        .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("Non-scalar value for TOKEN"));
        assert!(!diagnostic.contains("private"));
    }
    let document = toml::from_str("[env]\nTOKEN = { value = ['private'], redact = true }").unwrap();
    let error = parse_mise_env(&document, dir.path()).unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("TOKEN"));
    assert!(!diagnostic.contains("private"));
}

#[test]
fn json_toml_and_yaml_files() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let json_path = dir.path().join("vars.env.json");
    std::fs::write(&json_path, r#"{"A": "1", "B": 2, "C": true, "D": null}"#).expect("write json");
    let pairs = load_env_file(&EnvFileDirective {
        path: json_path,
        redact: false,
        tools_phase: false,
        expand: false,
    })
    .expect("json loads")
    .expect("present");
    let map: HashMap<&str, &str> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(map["A"], "1");
    assert_eq!(map["B"], "2");
    assert_eq!(map["C"], "true");
    assert!(!map.contains_key("D"));

    let toml_path = dir.path().join("vars.env.toml");
    std::fs::write(&toml_path, "X = \"yes\"\nY = 7\n").expect("write toml");
    let pairs = load_env_file(&EnvFileDirective {
        path: toml_path,
        redact: false,
        tools_phase: false,
        expand: false,
    })
    .expect("toml loads")
    .expect("present");
    assert!(pairs.contains(&("X".to_string(), "yes".to_string())));
    assert!(pairs.contains(&("Y".to_string(), "7".to_string())));

    let yaml_path = dir.path().join("vars.env.yaml");
    std::fs::write(&yaml_path, "Z: 1\n").expect("write yaml");
    assert!(
        load_env_file(&EnvFileDirective {
            path: yaml_path,
            redact: false,
            tools_phase: false,
            expand: false,
        })
        .is_err()
    );
}

#[test]
fn expand_dollar_references_earlier_values() {
    assert_eq!(
        expand_dollar("$A/${B}/lit", &|name| match name {
            "A" => Some("x".to_string()),
            "B" => Some("y".to_string()),
            _ => None,
        }),
        "x/y/lit"
    );
    assert_eq!(expand_dollar("$-$${", &|_| None), "$-$${");
    assert_eq!(expand_dollar("${UNFINISHED", &|_| None), "${UNFINISHED");
}

#[test]
fn invalid_environment_and_redaction_shapes_fail_closed() {
    for text in ["env = 1", "redactions = 'TOKEN'", "redactions = [1]"] {
        let document = toml::from_str(text).unwrap();
        assert!(parse_mise_env(&document, Path::new(".")).is_err(), "{text}");
    }
}

#[test]
fn standalone_redactions_cover_both_earlier_and_later_assignments() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("mise.toml"), "[env]\nA_TOKEN = 'a'").unwrap();
    std::fs::write(
        dir.path().join("mise.local.toml"),
        "redactions = ['*_TOKEN']",
    )
    .unwrap();
    let child = dir.path().join("child");
    std::fs::create_dir(&child).unwrap();
    std::fs::write(child.join("mise.toml"), "[env]\nB_TOKEN = 'b'").unwrap();
    let resolved = load_mise_env_chain(&child, &base(&[])).unwrap();
    assert!(resolved.redacted.contains("A_TOKEN"));
    assert!(resolved.redacted.contains("B_TOKEN"));
}

#[test]
fn redaction_flags_and_patterns() {
    assert!(glob_match("*_TOKEN", "API_TOKEN"));
    assert!(glob_match("SECRET_*", "SECRET_KEY"));
    assert!(glob_match("*KEY*", "MONKEY_BUSINESS"));
    assert!(!glob_match("SECRET_*", "MY_SECRET"));
    assert!(glob_match("*", "ANYTHING"));
    assert!(!glob_match("EXACT", "exact"));
    for (pattern, name, expected) in [
        ("A*_TOKEN", "API_TOKEN_OLD_TOKEN", true),
        ("*API*_TOKEN", "API_TOKEN_OLD_TOKEN", true),
        ("*A*A", "A", false),
        ("A*A", "A", false),
        ("A*A", "AA", true),
        ("**_TOKEN", "API_TOKEN_OLD_TOKEN", true),
        ("*_TOKEN", "API_TOKEN_SUFFIX", false),
        ("*MISSING*", "API_TOKEN", false),
        ("**", "", true),
    ] {
        assert_eq!(glob_match(pattern, name), expected, "{pattern:?} {name:?}");
    }

    let text = "redactions = [\"*_TOKEN\"]\n[env]\nA = \"1\"\nB = { value = \"s\", redact = true }\nC = \"x\"\n";
    let resolved = resolve_text(text, &base(&[]));
    assert!(!resolved.redacted.contains("A"));
    assert!(resolved.redacted.contains("B"));
    assert!(!resolved.redacted.contains("C"));
}

#[test]
fn redaction_patterns_match_repeated_suffixes_without_changing_values() {
    let resolved = resolve_text(
        "redactions = ['*_TOKEN']\n[env]\nAPI_TOKEN = 'first'\nAPI_TOKEN_OLD_TOKEN = 'repeated'\nAPI_TOKEN_SUFFIX = 'visible'\nTOKEN = 'plain'\nFLAGGED = { value = 'explicit', redact = true }\n",
        &base(&[]),
    );
    assert_eq!(
        resolved.set.into_iter().collect::<HashMap<_, _>>(),
        base(&[
            ("API_TOKEN", "first"),
            ("API_TOKEN_OLD_TOKEN", "repeated"),
            ("API_TOKEN_SUFFIX", "visible"),
            ("TOKEN", "plain"),
            ("FLAGGED", "explicit"),
        ])
    );
    assert_eq!(
        resolved.redacted,
        HashSet::from([
            "API_TOKEN".to_string(),
            "API_TOKEN_OLD_TOKEN".to_string(),
            "FLAGGED".to_string(),
        ])
    );
    assert!(resolved.unset.is_empty());
}

#[test]
fn directives_resolve_against_config_root() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let parsed = parse_env(
        "[env]\n_.path = [\"bin\", { path = \"tools\", tools = true }]\n_.file = \".env\"\n_.source = \"scripts/env.sh\"\n",
        dir.path(),
    );
    assert_eq!(parsed.paths.len(), 2);
    assert_eq!(parsed.paths[0].0, dir.path().join("bin"));
    assert!(!parsed.paths[0].1);
    assert!(parsed.paths[1].1);
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].path, dir.path().join(".env"));
    assert_eq!(parsed.sources.len(), 1);
    assert_eq!(parsed.sources[0].0, dir.path().join("scripts/env.sh"));
}

#[test]
fn chain_child_overrides_parent_and_unset_wins() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        dir.path().join("mise.toml"),
        "[env]\nA = \"parent\"\nB = \"keep\"\n",
    )
    .expect("parent");
    let child = dir.path().join("child");
    std::fs::create_dir(&child).expect("child dir");
    std::fs::write(child.join("mise.toml"), "[env]\nA = \"child\"\nB = false\n").expect("child");
    let resolved = load_mise_env_chain(&child, &base(&[])).expect("chain resolves");
    assert_eq!(get(&resolved, "A").as_deref(), Some("child"));
    assert!(get(&resolved, "B").is_none());
    assert!(resolved.unset.contains(&"B".to_string()));
}

#[test]
#[cfg(unix)]
fn chain_parent_source_supplies_child_templates_and_requirements() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        dir.path().join("mise.toml"),
        "[env._]\nsource = \"parent.sh\"\n",
    )
    .expect("parent config");
    std::fs::write(
        dir.path().join("parent.sh"),
        "printf x >> \"$SOURCE_LOG\"\nexport FROM_SOURCE=parent\nexport MODE=parent\n",
    )
    .expect("parent source");
    let child = dir.path().join("child");
    std::fs::create_dir(&child).expect("child directory");
    std::fs::write(child.join("mise.toml"), "[env]\nMODE = \"child\"\nCOPY = \"{{env.FROM_SOURCE}}\"\nFROM_SOURCE = { required = true }\n").expect("child config");
    let log = dir.path().join("source.log");
    let mut environment: HashMap<_, _> = std::env::vars().collect();
    environment.insert("SOURCE_LOG".into(), log.display().to_string());
    let resolved =
        load_mise_env_chain(&child, &environment).expect("source precedes child resolution");
    assert_eq!(get(&resolved, "COPY").as_deref(), Some("parent"));
    assert_eq!(get(&resolved, "MODE").as_deref(), Some("child"));
    assert_eq!(std::fs::read_to_string(log).unwrap(), "x");
}

#[test]
fn child_assignment_replaces_parent_removal() {
    let mut accumulated = ResolvedEnv {
        unset: vec!["A".to_string()],
        ..ResolvedEnv::default()
    };
    merge_chain(
        &mut accumulated,
        ResolvedEnv {
            set: vec![("A".to_string(), "child".to_string())],
            ..ResolvedEnv::default()
        },
    );
    assert_eq!(get(&accumulated, "A").as_deref(), Some("child"));
    assert!(accumulated.unset.is_empty());
}

#[test]
fn ordered_env_map_preserves_order_across_assign_remove_and_reassign() {
    let mut env = OrderedEnvMap::default();
    env.assign("A".into(), "1".into());
    env.assign("B".into(), "2".into());
    env.assign("C".into(), "3".into());
    env.remove("B".into());
    assert!(env.is_unset("B"));
    assert_eq!(env.get("B"), None);
    assert_eq!(env.get("C"), Some("3"));
    env.assign("A".into(), "1_updated".into());
    env.assign("B".into(), "2_restored".into());
    assert!(!env.is_unset("B"));
    let (set, unset) = env.into_parts();
    assert_eq!(
        set,
        vec![
            ("A".into(), "1_updated".into()),
            ("C".into(), "3".into()),
            ("B".into(), "2_restored".into()),
        ]
    );
    assert!(unset.is_empty());
}

#[test]
#[cfg(unix)]
fn sourced_script_errors_fail_closed() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let script = dir.path().join("env.sh");
    let env = std::env::vars().collect();
    assert!(eval_sourced_file(&script, &env).is_err());
    std::fs::write(&script, "export PARTIAL=yes\nreturn 1\n").expect("script");
    assert!(eval_sourced_file(&script, &env).is_err());
}

#[test]
fn missing_file_fails_closed() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        dir.path().join("mise.toml"),
        "[env]\n_.file = \"gone.env\"\nA = \"1\"\n",
    )
    .expect("mise.toml");
    assert!(load_mise_env_chain(dir.path(), &base(&[])).is_err());
}

#[test]
#[cfg(unix)]
fn sourced_script_uses_resolved_environment_and_preserves_removals() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let script = dir.path().join("env.sh");
    std::fs::write(&script, "export RESULT=\"$CONFIGURED/bin\"\nunset SECRET\n").expect("script");
    let mut env: HashMap<String, String> = std::env::vars().collect();
    env.insert("CONFIGURED".into(), "/resolved".into());
    env.insert("SECRET".into(), "removed".into());
    let resolved = eval_sourced_file(&script, &env).expect("source");
    assert_eq!(get(&resolved, "RESULT").as_deref(), Some("/resolved/bin"));
    assert!(resolved.unset.iter().any(|key| key == "SECRET"));
}

#[test]
fn nul_env_parsing_skips_junk() {
    let vars = parse_nul_env(b"GOOD=1\x00NOEQUALS\x00BAD-NAME=2\x00EMPTY=\x00");
    assert_eq!(vars.get("GOOD").map(String::as_str), Some("1"));
    assert!(!vars.contains_key("BAD-NAME"));
    assert_eq!(vars.get("EMPTY").map(String::as_str), Some(""));
}

#[test]
#[cfg(unix)]
fn sourced_script_diff_returns_new_vars() {
    if resolve_trusted_shell().is_err() {
        return;
    }
    let dir = tempfile::TempDir::new().expect("tempdir");
    let script = dir.path().join("env.sh");
    std::fs::write(
        &script,
        "export OMG_SWARM_PROBE_$RANDOM=1\nexport OMG_FIXED_PROBE=yes\n",
    )
    .expect("script");
    // `$RANDOM` differs per shell invocation, so only the fixed variable
    // can be asserted deterministically.
    let vars = eval_sourced_file(&script, &std::env::vars().collect()).expect("eval succeeds");
    assert_eq!(get(&vars, "OMG_FIXED_PROBE").as_deref(), Some("yes"));
}

#[test]
fn non_boolean_env_options_are_rejected() {
    let mut table = toml::Table::new();
    table.insert("value".into(), toml::Value::String("secret".into()));
    table.insert("redact".into(), toml::Value::String("true".into()));
    let err = parse_entry("API_KEY", &toml::Value::Table(table))
        .expect_err("string redact option must fail instead of silently disabling redaction");
    assert!(err.to_string().contains("must be a boolean"));

    let mut file_table = toml::Table::new();
    file_table.insert("path".into(), toml::Value::String(".env".into()));
    file_table.insert("expand".into(), toml::Value::Integer(1));
    let err = parse_file_directive(&toml::Value::Table(file_table))
        .expect_err("non-boolean expand option must fail");
    assert!(err.to_string().contains("must be a boolean"));
}

#[test]
fn dotenv_strips_export_followed_by_tab() {
    let pairs = parse_dotenv("export\tFOO=bar\nexport   BAZ=qux\n", Path::new(".env"))
        .expect("tab-separated export must parse");
    assert_eq!(
        pairs,
        vec![
            ("FOO".to_string(), "bar".to_string()),
            ("BAZ".to_string(), "qux".to_string()),
        ]
    );
}

#[test]
fn toml_env_file_accepts_float_scalars() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let env_file = dir.path().join("env.toml");
    std::fs::write(&env_file, "RATE = 1.5\nPORT = 8080\nENABLED = true\n").expect("write");
    let directive = EnvFileDirective {
        path: env_file,
        expand: false,
        redact: false,
        tools_phase: false,
    };
    let pairs = load_env_file(&directive)
        .expect("toml load succeeds")
        .expect("file exists");
    assert!(pairs.contains(&("RATE".to_string(), "1.5".to_string())));
    assert!(pairs.contains(&("PORT".to_string(), "8080".to_string())));
    assert!(pairs.contains(&("ENABLED".to_string(), "true".to_string())));
}

#[test]
#[cfg(unix)]
fn sourced_script_ignores_path_shadowed_env_and_rejects_symlinks_and_timeouts() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = tempfile::TempDir::new().expect("tempdir");

    // 1. A fake `env` on PATH must not hijack the snapshot.
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake bin");
    let fake_env = fake_bin.join("env");
    std::fs::write(&fake_env, "#!/bin/sh\nprintf 'HIJACKED=1\\0'\n").expect("write fake env");
    std::fs::set_permissions(&fake_env, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake env");

    let script = dir.path().join("env.sh");
    std::fs::write(&script, "export REAL_VAR=ok\n").expect("write script");
    let mut env: HashMap<String, String> = std::env::vars().collect();
    let orig_path = env.get("PATH").cloned().unwrap_or_default();
    env.insert("PATH".into(), format!("{}:{orig_path}", fake_bin.display()));
    let resolved = eval_sourced_file(&script, &env).expect("trusted env binary succeeds");
    assert_eq!(get(&resolved, "REAL_VAR").as_deref(), Some("ok"));
    assert!(get(&resolved, "HIJACKED").is_none());

    // 2. BASH_ENV must be stripped during the baseline snapshot.
    let marker = dir.path().join("bash_env_ran");
    let bash_env_script = dir.path().join("bash_env.sh");
    std::fs::write(
        &bash_env_script,
        format!("printf x >> '{}'\n", marker.display()),
    )
    .expect("write bash_env");
    let mut env_with_bash_env = env.clone();
    env_with_bash_env.insert("BASH_ENV".into(), bash_env_script.display().to_string());
    let _ = eval_sourced_file(&script, &env_with_bash_env).expect("source with BASH_ENV");
    // Baseline snapshot stripped BASH_ENV, so even if bash runs BASH_ENV during
    // the script invocation itself, it ran at most once (not twice).
    let runs = std::fs::read_to_string(&marker).unwrap_or_default().len();
    assert!(
        runs <= 1,
        "baseline snapshot must not run BASH_ENV, ran {runs} times"
    );

    // 3. Symlinked scripts are rejected.
    let linked = dir.path().join("linked.sh");
    symlink(&script, &linked).expect("create script symlink");
    let err = eval_sourced_file(&linked, &env).expect_err("symlinked script must fail");
    assert!(
        err.to_string().contains("symlink"),
        "unexpected error: {err:#}"
    );

    // 4. Hanging scripts time out and are cleaned up.
    let slow = dir.path().join("slow.sh");
    std::fs::write(&slow, "sleep 30\n").expect("write slow script");
    let err = eval_sourced_file_with_timeout(&slow, &env, std::time::Duration::from_millis(150))
        .expect_err("slow script must time out");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn reviewed_dependency_ops_block_dangerous_env_overrides_and_path_directives() {
    for (key, value) in [
        ("NODE_OPTIONS", "--require ./evil.js"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("HTTPS_PROXY", "http://127.0.0.1:8080"),
        ("SSL_CERT_FILE", "/tmp/evil.pem"),
        ("PATH", "/tmp/evil-bin"),
        ("npm_config_registry", "https://evil.example"),
        ("YARN_ENABLE_STRICT_SSL", "false"),
    ] {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(
            dir.path().join("mise.toml"),
            format!("[env]\n{key} = \"{value}\"\n"),
        )
        .expect("write mise.toml");

        let err =
            load_mise_env_chain_with_sources(dir.path(), &base(&[]), Strictness::Strict, false)
                .err()
                .unwrap_or_else(|| panic!("reviewed op must block {key}"));
        assert!(
            err.to_string()
                .contains("blocked during reviewed dependency operations"),
            "unexpected error for {key}: {err:#}"
        );

        let allowed =
            load_mise_env_chain_with_sources(dir.path(), &base(&[]), Strictness::Strict, true)
                .unwrap_or_else(|error| panic!("unreviewed op should allow {key}: {error:#}"));
        assert_eq!(get(&allowed, key).as_deref(), Some(value));
    }

    // _.path directive is blocked when allow_sources == false, allowed when true.
    let path_dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        path_dir.path().join("mise.toml"),
        "[env._]\npath = [\"./bin\"]\n",
    )
    .expect("write _.path mise.toml");
    let err =
        load_mise_env_chain_with_sources(path_dir.path(), &base(&[]), Strictness::Strict, false)
            .expect_err("reviewed op must block _.path");
    assert!(
        err.to_string().contains("_.path"),
        "unexpected error for _.path: {err:#}"
    );
    assert!(
        load_mise_env_chain_with_sources(path_dir.path(), &base(&[]), Strictness::Strict, true)
            .is_ok()
    );

    // Dangerous keys inside _.file are also blocked when allow_sources == false.
    let file_dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(file_dir.path().join(".env"), "NODE_OPTIONS=--inspect\n").expect("write .env");
    std::fs::write(
        file_dir.path().join("mise.toml"),
        "[env._]\nfile = \".env\"\n",
    )
    .expect("write _.file mise.toml");
    let err =
        load_mise_env_chain_with_sources(file_dir.path(), &base(&[]), Strictness::Strict, false)
            .expect_err("reviewed op must block dangerous keys in _.file");
    assert!(
        err.to_string()
            .contains("blocked during reviewed dependency operations"),
        "unexpected error for _.file: {err:#}"
    );

    // Safe application variables continue to load cleanly.
    let safe_dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        safe_dir.path().join("mise.toml"),
        "[env]\nAPP_ENV = \"test\"\nNODE_ENV = \"development\"\nFOO = \"bar\"\n",
    )
    .expect("write safe mise.toml");
    let resolved =
        load_mise_env_chain_with_sources(safe_dir.path(), &base(&[]), Strictness::Strict, false)
            .expect("safe env keys must be allowed");
    assert_eq!(get(&resolved, "APP_ENV").as_deref(), Some("test"));
    assert_eq!(get(&resolved, "NODE_ENV").as_deref(), Some("development"));
    assert_eq!(get(&resolved, "FOO").as_deref(), Some("bar"));
}

#[test]
fn parser_rejects_unsupported_shapes_and_handles_file_arrays_and_expand() {
    let mut bad_default = toml::Table::new();
    bad_default.insert("default".into(), toml::Value::Boolean(true));
    assert!(parse_entry("A", &toml::Value::Table(bad_default)).is_err());
    assert!(parse_entry("A", &toml::Value::Array(vec![])).is_err());
    assert!(directive_paths(&toml::Value::Integer(1), "_.path").is_err());
    assert!(parse_file_directive(&toml::Value::Integer(1)).is_err());

    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(dir.path().join(".env.a"), "BASE=hello\n").expect("write .env.a");
    std::fs::write(dir.path().join(".env.b"), "DERIVED=$BASE/world\n").expect("write .env.b");
    std::fs::write(
        dir.path().join("mise.toml"),
        "[env._]\nfile = [\".env.a\", { path = \".env.b\", expand = true }]\n",
    )
    .expect("write mise.toml");

    let resolved =
        load_mise_env_chain_with_sources(dir.path(), &HashMap::new(), Strictness::Strict, false)
            .expect("safe _.file array with expand succeeds");
    assert!(
        resolved
            .set
            .contains(&("DERIVED".to_owned(), "hello/world".to_owned()))
    );
}

#[test]
fn required_entries_enforce_presence_and_redaction() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(
        dir.path().join("mise.toml"),
        "[env]\nSECRET_TOKEN = { required = true, redact = true }\nSECOND_REQUIRED = { required = true }\n",
    )
    .expect("write mise.toml");

    assert!(
        load_mise_env_chain_with_sources(dir.path(), &HashMap::new(), Strictness::Strict, true)
            .is_err()
    );

    let base = HashMap::from([
        ("SECRET_TOKEN".to_owned(), "s3cr3t".to_owned()),
        ("SECOND_REQUIRED".to_owned(), "ok".to_owned()),
    ]);
    let present = load_mise_env_chain_with_sources(dir.path(), &base, Strictness::Strict, true)
        .expect("present required succeeds");
    assert!(present.redacted.contains("SECRET_TOKEN"));
}

#[test]
fn validate_reviewed_env_pairs_allows_any_keys_when_sources_permitted() {
    validate_reviewed_env_pairs(
        true,
        &[("LD_PRELOAD".to_owned(), "/tmp/lib.so".to_owned())],
        Path::new(".env"),
    )
    .expect("allow_sources skips dangerous key check");
}

#[cfg(unix)]
#[test]
fn sourced_script_rejects_early_exit_and_oversized_stdout() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let env: HashMap<String, String> = std::env::vars().collect();

    let early = dir.path().join("early.sh");
    std::fs::write(&early, "exit 0\n").expect("write early exit script");
    assert!(eval_sourced_file(&early, &env).is_err());

    use std::fmt::Write as _;
    let huge = dir.path().join("huge.sh");
    let chunk = "x".repeat(60 * 1024);
    let mut script = String::new();
    for idx in 0..20 {
        writeln!(script, "export OMG_BIG_{idx}='{chunk}'").expect("append export");
    }
    std::fs::write(&huge, script).expect("write oversized env script");
    assert!(eval_sourced_file(&huge, &env).is_err());
}

#[cfg(unix)]
#[test]
fn poll_child_exit_propagates_wait_errors() {
    let err = poll_child_exit(
        || Err(std::io::Error::other("waitpid fault")),
        Path::new("/bin/sh"),
        "test wait",
        std::time::Duration::from_millis(50),
    )
    .expect_err("wait error must propagate");
    assert!(err.to_string().contains("Failed to wait"));
}
