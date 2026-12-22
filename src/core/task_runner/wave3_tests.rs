use super::*;
use std::fs;
use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn mise_native_plan_executes_once_with_isolated_env_cwd_and_arguments() {
    let root = TempDir::new().unwrap();
    let child = root.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::write(
        root.path().join("mise.toml"),
        r#"
[tasks.setup]
run = "printf 'setup:%s\\n' \"${OMG_TASK_SCOPE-unset}\" >> trace"
[tasks.left]
depends = ["setup"]
run = "printf 'left\\n' >> trace"
[tasks.right]
depends = ["setup"]
run = "printf 'right\\n' >> trace"
[tasks.build]
depends = ["left", "right"]
dir = "child"
env.OMG_TASK_SCOPE = "root-only"
env.OMG_TASK_ROOT = "{{config_root}}"
run = "printf '%s|%s|%s' \"$OMG_TASK_SCOPE\" \"$1\" \"$OMG_TASK_ROOT\" > result"
"#,
    )
    .unwrap();
    let before = std::env::current_dir().unwrap();
    execute_native_mise_task(&child, "build", &["literal $HOME; argument".into()]).unwrap();
    assert_eq!(
        fs::read_to_string(root.path().join("trace")).unwrap(),
        "setup:unset\nleft\nright\n"
    );
    assert_eq!(
        fs::read_to_string(child.join("result")).unwrap(),
        format!(
            "root-only|literal $HOME; argument|{}",
            root.path().display()
        )
    );
    assert_eq!(std::env::current_dir().unwrap(), before);
}

#[cfg(unix)]
#[test]
fn mise_native_failure_stops_dependents_and_invalid_graph_has_no_side_effects() {
    let root = TempDir::new().unwrap();
    for dependency in ["missing", "build"] {
        fs::write(root.path().join("mise.toml"), format!("[tasks.setup]\nrun='touch marker'\n[tasks.build]\ndepends=['setup','{dependency}']\nrun='touch result'\n")).unwrap();
        assert!(execute_native_mise_task(root.path(), "build", &[]).is_err());
        assert!(!root.path().join("marker").exists());
    }
    fs::write(root.path().join("mise.toml"), "[tasks.setup]\nrun=['false','touch marker']\n[tasks.build]\ndepends=['setup']\nrun='touch result'\n").unwrap();
    assert!(execute_native_mise_task(root.path(), "build", &[]).is_err());
    assert!(!root.path().join("marker").exists());
    assert!(!root.path().join("result").exists());
}

#[test]
fn makefile_parser_extracts_only_rule_targets() {
    let temp = TempDir::new().unwrap();
    let makefile = "\
CC := gcc
CFLAGS = -Wall
URL = https://example.com:8443/repo.git
PATH_VALUE = cache:bin
include other.mk
-include generated.d

build: main.o
\t@echo building

test run:
\tcargo test

.PHONY: build
pattern: %.o
var_colon ::= value
";
    fs::write(temp.path().join("Makefile"), makefile).unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let mut tasks = Vec::new();
    detector.detect_makefile_tasks(&mut tasks).unwrap();

    let names: Vec<&str> = tasks.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["build", "test", "run"]);
}

#[test]
fn makefile_parser_dedupes_repeated_targets() {
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join("Makefile"),
        "build:\n\t@echo one\n\nbuild:\n\t@echo two\n",
    )
    .unwrap();

    let detector = TaskDetector::new(temp.path().to_path_buf()).unwrap();
    let mut tasks = Vec::new();
    detector.detect_makefile_tasks(&mut tasks).unwrap();

    assert_eq!(tasks.len(), 1);
}

#[test]
fn arg_separator_only_applies_to_flag_swallowing_managers() {
    assert!(needs_arg_separator("npm"));
    assert!(!needs_arg_separator("pnpm"));
    assert!(needs_arg_separator("yarn"));
    assert!(needs_arg_separator("composer"));
    assert!(!needs_arg_separator("cargo"));
    assert!(!needs_arg_separator("bun"));

    // Separator is inserted only when there are extra args to protect.
    assert_eq!(
        with_arg_separator(
            "npm",
            vec!["run".into(), "build".into()],
            &["--minify".to_string()]
        ),
        vec!["run".to_string(), "build".to_string(), "--".to_string()]
    );
    assert_eq!(
        with_arg_separator("npm", vec!["run".into()], &[]),
        vec!["run".to_string()]
    );
    assert_eq!(
        with_arg_separator("npm", vec!["install".into()], &["--offline".into()]),
        ["install"]
    );
}

#[cfg(unix)]
const MISE_STEP_SHELL: &str = "/bin/sh";
#[cfg(not(unix))]
const MISE_STEP_SHELL: &str = "sh";

fn expected_mise_step(cmd: &str) -> String {
    format!("{MISE_STEP_SHELL} -c '{cmd}' \"$0\" \"$@\"")
}

#[test]
fn mise_toml_tasks_detect_string_and_array_runs() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[tasks.hello]\nrun = \"echo hi\"\n[tasks.build]\nrun = [\"echo a\", \"echo b\"]\n[tasks.nodeps]\ndescription = \"no run key\"\n",
    )
    .unwrap();
    let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
    let tasks = detector.detect().unwrap();
    let hello = tasks.iter().find(|task| task.name == "hello").unwrap();
    assert_eq!(hello.command, "sh");
    assert_eq!(
        hello.args,
        vec![
            "-c".to_string(),
            expected_mise_step("echo hi"),
            "hello".to_string()
        ]
    );
    assert_eq!(hello.source, "mise.toml");
    assert!(matches!(hello.ecosystem, Ecosystem::Mise));
    let build = tasks.iter().find(|task| task.name == "build").unwrap();
    assert_eq!(
        build.args[1],
        format!(
            "{} && {}",
            expected_mise_step("echo a"),
            expected_mise_step("echo b")
        )
    );
    assert!(tasks.iter().all(|task| task.name != "nodeps"));
}

#[test]
fn mise_task_environment_is_passed_without_argv_secrets() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("vals.env"), "FROM_FILE=1\n").unwrap();
    let document: toml::Value = toml::from_str(
        "run = \"echo hi\"\n[env]\nA = \"1\"\nB = false\nD = \"{{config_root}}/bin\"\n[env._]\nfile = \"vals.env\"\npath = [\"p1\", \"p2\"]\nsource = \"s.sh\"\n",
    )
    .unwrap();
    fs::write(dir.path().join("s.sh"), "export FROM_SOURCE=\"$A\"\n").unwrap();
    let parsed = crate::config::mise_env::parse_mise_env(&document, dir.path()).unwrap();
    let mut command = Command::new("sh");
    command.args([
        "-c",
        "printf '%s|%s|%s' \"$FROM_FILE\" \"$D\" \"$FROM_SOURCE\"",
    ]);
    let resolved = crate::config::mise_env::resolve_task_env(
        &parsed,
        &command_environment(&command).unwrap(),
        dir.path(),
    )
    .unwrap();
    apply_resolved_environment(&mut command, &resolved);
    let output = command.output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("1|{}/bin|1", dir.path().display())
    );
    assert!(command.get_args().all(|arg| {
        !arg.to_string_lossy()
            .contains(&dir.path().display().to_string())
    }));
}

#[test]
#[cfg(unix)]
fn mise_child_source_sees_parent_path_directives() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[env._]\npath = ['parent-bin']\n",
    )
    .unwrap();
    let child = dir.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::write(child.join("mise.toml"), "[env._]\nsource = 'child.sh'\n").unwrap();
    fs::write(child.join("child.sh"), "export SOURCE_PATH=\"$PATH\"\n").unwrap();
    let mut command = Command::new("sh");
    let resolved = crate::config::mise_env::load_mise_env_chain(
        &child,
        &command_environment(&command).unwrap(),
        crate::config::mise_env::Strictness::Strict,
    )
    .unwrap();
    apply_resolved_environment(&mut command, &resolved);
    let environment = command_environment(&command).unwrap();
    assert!(
        environment["SOURCE_PATH"]
            .split(':')
            .any(|path| path == dir.path().join("parent-bin").to_string_lossy()),
        "child source did not see the parent's configured executable path"
    );
}

#[test]
#[cfg(unix)]
fn mise_child_paths_survive_parent_source_path_changes() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[env._]\nsource = 'parent.sh'\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("parent.sh"),
        "export PATH=\"$PATH:/source-extra\"\n",
    )
    .unwrap();
    let child = dir.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::write(child.join("mise.toml"), "[env._]\npath = ['child-bin']\n").unwrap();
    let mut command = Command::new("sh");
    let resolved = crate::config::mise_env::load_mise_env_chain(
        &child,
        &command_environment(&command).unwrap(),
        crate::config::mise_env::Strictness::Strict,
    )
    .unwrap();
    apply_resolved_environment(&mut command, &resolved);
    let environment = command_environment(&command).unwrap();
    assert!(
        environment["PATH"]
            .split(':')
            .any(|path| path == child.join("child-bin").to_string_lossy()),
        "parent source assignment erased the child's later path directive"
    );
    assert_eq!(
        environment["PATH"]
            .split(':')
            .filter(|path| *path == "/source-extra")
            .count(),
        1
    );
}

#[test]
fn mise_task_env_detection_never_embeds_values() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[tasks.with_env]\nrun = \"echo hi\"\n[tasks.with_env.env]\nA = \"1\"\n[tasks.plain]\nrun = \"echo yo\"\n[tasks.with_object]\nrun = \"echo obj\"\n[tasks.with_object.env]\nA = { value = \"x\" }\n",
    )
    .unwrap();
    let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
    let tasks = detector.detect().unwrap();
    let with_env = tasks.iter().find(|task| task.name == "with_env").unwrap();
    assert_eq!(with_env.args[1], expected_mise_step("echo hi"));
    let plain = tasks.iter().find(|task| task.name == "plain").unwrap();
    assert_eq!(plain.args[1], expected_mise_step("echo yo"));
    let with_object = tasks
        .iter()
        .find(|task| task.name == "with_object")
        .unwrap();
    assert_eq!(with_object.args[1], expected_mise_step("echo obj"));
}

#[test]
fn mise_steps_stop_after_failure_and_preserve_first_argument() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("mise.toml"), "[tasks.stop]\nrun = ['false', 'echo skipped; echo must_not_run']\n[tasks.args]\nrun = 'printf %s \"$1\"'\n").unwrap();
    let tasks = TaskDetector::new(dir.path().to_path_buf())
        .unwrap()
        .detect()
        .unwrap();
    let stop = tasks.iter().find(|task| task.name == "stop").unwrap();
    let output = Command::new(&stop.command)
        .args(&stop.args)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let args = tasks.iter().find(|task| task.name == "args").unwrap();
    let output = Command::new(&args.command)
        .args(&args.args)
        .arg("first")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"first");
}

#[test]
fn mise_task_env_rejects_unknown_directive() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mise.toml"),
        "[tasks.bad]\nrun = \"echo hi\"\n[tasks.bad.env._]\nbogus = \"x\"\n",
    )
    .unwrap();
    let detector = TaskDetector::new(dir.path().to_path_buf()).unwrap();
    assert!(detector.detect().is_err());
}

#[test]
fn mise_ecosystem_resolves_by_name() {
    assert!(Ecosystem::Mise.matches("mise"));
    assert_eq!(Ecosystem::Mise.to_string(), "mise");
}

#[test]
fn validate_task_name_rejects_empty_and_option_like_names() {
    assert!(validate_task_name("build:prod").is_ok());
    assert!(validate_task_name("").is_err());
    assert!(validate_task_name("-f").is_err());
    assert!(validate_task_name("--version").is_err());
}
