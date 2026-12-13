use std::fs;

use anyhow::Result;

use super::{Ecosystem, TaskDetector};

#[test]
fn deno_and_composer_keep_distinct_runners_for_the_same_script_name() -> Result<()> {
    let project = tempfile::tempdir()?;
    fs::write(
        project.path().join("deno.json"),
        r#"{"tasks":{"verify":"deno check main.ts"}}"#,
    )?;
    fs::write(
        project.path().join("composer.json"),
        r#"{"scripts":{"verify":"php vendor/bin/phpunit"}}"#,
    )?;
    let detector = TaskDetector::new(project.path().to_owned())?;
    let mut tasks = Vec::new();
    detector.detect_deno_tasks(&mut tasks)?;
    detector.detect_php_tasks(&mut tasks)?;

    assert_eq!(tasks.len(), 2);
    let deno = &tasks[0];
    assert_eq!(deno.name, "verify");
    assert_eq!(deno.source, "deno.json");
    assert_eq!(deno.ecosystem, Ecosystem::Deno);
    assert_eq!(deno.command, "deno");
    assert_eq!(deno.args, ["task", "verify"]);

    let composer = &tasks[1];
    assert_eq!(composer.name, "verify");
    assert_eq!(composer.source, "composer.json");
    assert_eq!(composer.ecosystem, Ecosystem::Php);
    assert_eq!(composer.command, "composer");
    assert_eq!(composer.args, ["run-script", "verify"]);
    Ok(())
}

#[test]
fn manifests_without_task_sections_add_no_scripts() -> Result<()> {
    let project = tempfile::tempdir()?;
    fs::write(project.path().join("deno.json"), r#"{"imports":{}}"#)?;
    fs::write(project.path().join("composer.json"), r#"{"require":{}}"#)?;
    fs::write(project.path().join("pyproject.toml"), "[tool.ruff]\n")?;

    let detector = TaskDetector::new(project.path().to_owned())?;
    let mut tasks = Vec::new();
    detector.detect_deno_tasks(&mut tasks)?;
    detector.detect_php_tasks(&mut tasks)?;
    detector.detect_python_tasks(&mut tasks)?;
    assert!(tasks.is_empty(), "{tasks:?}");
    Ok(())
}

#[test]
fn invalid_deno_or_composer_manifest_reports_the_failing_path() -> Result<()> {
    for manifest in ["deno.json", "composer.json"] {
        let project = tempfile::tempdir()?;
        let path = project.path().join(manifest);
        fs::write(&path, "{")?;
        let detector = TaskDetector::new(project.path().to_owned())?;
        let error = detector
            .detect()
            .expect_err("invalid JSON must stop discovery");
        assert_eq!(
            error.to_string(),
            format!("Failed to parse {}", path.display())
        );
        assert!(error.is::<serde_json::Error>());
    }
    Ok(())
}

#[test]
fn python_discovery_keeps_poetry_and_only_pipfile_script_keys() -> Result<()> {
    let project = tempfile::tempdir()?;
    fs::write(
        project.path().join("pyproject.toml"),
        "[tool.poetry.scripts]\npublish = 'example.cli:publish'\n",
    )?;
    fs::write(
        project.path().join("Pipfile"),
        r#"[packages]
requests = "*"
[scripts]
    # disabled = "python old.py"

    lint = "ruff check --output-format=json"
check-types="mypy src"
[dev-packages]
pytest = "*"
"#,
    )?;

    let detector = TaskDetector::new(project.path().to_owned())?;
    let mut tasks = Vec::new();
    detector.detect_python_tasks(&mut tasks)?;

    assert_eq!(tasks.len(), 3);
    assert!(tasks.iter().all(|task| task.ecosystem == Ecosystem::Python));
    for (name, source, command) in [
        ("publish", "pyproject.toml", "poetry"),
        ("lint", "Pipfile", "pipenv"),
        ("check-types", "Pipfile", "pipenv"),
    ] {
        let task = tasks.iter().find(|task| task.name == name).expect(name);
        assert_eq!(task.source, source);
        assert_eq!(task.command, command);
        assert_eq!(task.args, ["run", name]);
    }
    Ok(())
}
