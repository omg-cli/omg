//! Watch mode and parallel task execution orchestration.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use super::{run_task, validate_task_name};
use crate::cli::style;

pub(super) const MAX_PARALLEL_TASKS: usize = 16;

pub(super) fn is_ignored_watch_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some(
                "target"
                    | "node_modules"
                    | ".git"
                    | "dist"
                    | "build"
                    | "out"
                    | ".next"
                    | "coverage"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
            )
        )
    })
}

pub(super) fn should_rerun(project_root: &Path, event: &notify::Event) -> bool {
    use notify::event::{AccessKind, AccessMode, EventKind};

    if event.need_rescan() {
        return true;
    }
    // inotify reports opens from the task itself, even for read-only inputs.
    if let EventKind::Access(access) = event.kind
        && access != AccessKind::Close(AccessMode::Write)
    {
        return false;
    }
    // A rename across the ignored directory boundary still affects sources.
    event.paths.is_empty()
        || event
            .paths
            .iter()
            .any(|path| !is_ignored_watch_path(path.strip_prefix(project_root).unwrap_or(path)))
}

/// Run a task in watch mode - re-run on file changes
///
/// Synchronous and blocking by design: the process lives in the watch loop.
pub fn run_task_watch(task_name: &str, extra_args: &[String]) -> Result<()> {
    // Fail fast on invalid task names instead of watching forever for a task
    // that can never pass validation.
    validate_task_name(task_name)?;
    let current_dir = std::env::current_dir()?;
    run_task_watch_in(task_name, extra_args, &current_dir, true)
}

fn run_task_watch_in(
    task_name: &str,
    extra_args: &[String],
    current_dir: &Path,
    keep_watching: bool,
) -> Result<()> {
    use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc::sync_channel;

    let watch_root = current_dir.to_path_buf();

    println!(
        "{} Watch mode: {} (Ctrl+C to stop)\n",
        style::runtime("OMG"),
        style::package(task_name)
    );

    // Set up file watcher. Events under build-artifact/VCS directories relative
    // to the project root are dropped, and notifications coalesce into a single
    // pending trigger so slow jobs cannot accumulate unbounded event queues.
    let (tx, rx) = sync_channel::<()>(1);
    let mut watcher = RecommendedWatcher::new(
        move |res: std::result::Result<notify::Event, notify::Error>| match res {
            Ok(event) if should_rerun(&watch_root, &event) => {
                let _ = tx.try_send(());
            }
            Ok(_) => {}
            Err(error) => eprintln!("{} Watch error: {error}", style::caution("!")),
        },
        Config::default().with_poll_interval(Duration::from_millis(500)),
    )?;

    // Watch conventional source directories. Only when none exist do we fall
    // back to the project root (with the noise filter above as protection).
    let watch_dirs = ["src", "lib", "app", "pages", "components", "tests"];
    let mut watched_any = false;
    for dir in watch_dirs {
        let path = current_dir.join(dir);
        if !path.exists() {
            continue;
        }
        match watcher.watch(&path, RecursiveMode::Recursive) {
            Ok(()) => watched_any = true,
            Err(error) => {
                eprintln!(
                    "{} Failed to watch {}: {error}",
                    style::caution("!"),
                    path.display()
                );
            }
        }
    }
    if !watched_any {
        watcher
            .watch(current_dir, RecursiveMode::Recursive)
            .map_err(|error| {
                anyhow::anyhow!("Failed to watch {}: {error}", current_dir.display())
            })?;
    }

    // Subscribe first so edits during the initial run queue a follow-up.
    if let Err(error) = run_task(task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }
    println!("  {} Watching for changes...\n", style::dim("→"));

    if !keep_watching {
        drop(watcher);
    }

    process_watch_events(&rx, Duration::from_millis(300), || {
        rerun_task_in_watch(task_name, extra_args);
    });
    Ok(())
}

pub(super) fn process_watch_events<T>(
    receiver: &std::sync::mpsc::Receiver<T>,
    debounce: Duration,
    mut rerun: impl FnMut(),
) {
    while receiver.recv().is_ok() {
        // Wait for a quiet debounce window, resetting it for every new event.
        // Events queued while the task runs become one subsequent batch rather
        // than one rerun per stale event.
        let disconnected = loop {
            match receiver.recv_timeout(debounce) {
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break false,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break true,
            }
        };
        rerun();
        if disconnected {
            break;
        }
    }
}

fn rerun_task_in_watch(task_name: &str, extra_args: &[String]) {
    println!(
        "\n{} File changed, re-running {}...\n",
        style::caution("→"),
        style::accent(task_name)
    );
    if let Err(error) = run_task(task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }
}

pub(super) fn parse_parallel_task_names(tasks: &str) -> Result<Vec<String>> {
    let count = tasks.split(',').count();
    if count > MAX_PARALLEL_TASKS {
        anyhow::bail!("At most {MAX_PARALLEL_TASKS} parallel tasks are allowed (received {count})");
    }
    let mut task_names = Vec::with_capacity(count);
    for name in tasks.split(',').map(str::trim) {
        anyhow::ensure!(!name.is_empty(), "Parallel task names must not be empty");
        validate_task_name(name)?;
        task_names.push(name.to_owned());
    }
    Ok(task_names)
}

pub(super) async fn run_on_blocking_worker<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("Task worker panicked")?
}

/// Run multiple tasks in parallel (comma-separated task names).
pub async fn run_tasks_parallel(tasks_str: &str, extra_args: &[String]) -> Result<()> {
    let mut task_names = parse_parallel_task_names(tasks_str)?;

    if task_names.len() == 1 {
        let task = task_names
            .pop()
            .context("Single parallel task was unexpectedly missing")?;
        let args = extra_args.to_vec();
        return run_on_blocking_worker(move || run_task(&task, &args)).await;
    }

    println!(
        "{} Running {} tasks in parallel: {}\n",
        style::runtime("OMG"),
        task_names.len(),
        style::package(&task_names.join(", "))
    );

    let handles: Vec<_> = task_names
        .into_iter()
        .map(|task| {
            let args = extra_args.to_vec();
            tokio::task::spawn_blocking(move || {
                let result = run_task(&task, &args);
                (task, result)
            })
        })
        .collect();

    let mut all_success = true;
    for handle in handles {
        match handle.await {
            Ok((task, Ok(()))) => {
                println!("  {} Task '{}' completed", style::positive("✓"), task);
            }
            Ok((task, Err(e))) => {
                println!("  {} Task '{}' failed: {}", style::negative("✗"), task, e);
                all_success = false;
            }
            Err(e) => {
                println!("  {} Task panicked: {}", style::negative("✗"), e);
                all_success = false;
            }
        }
    }

    if all_success {
        println!("\n{}", style::positive("All tasks completed successfully!"));
        Ok(())
    } else {
        anyhow::bail!("Some tasks failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn watch_setup_covers_source_subdir_root_fallback_and_rerun() {
        let root_only = TempDir::new().expect("root tempdir");
        run_task_watch_in("omg-missing-watch-task", &[], root_only.path(), false)
            .expect("watch setup with root fallback");

        let with_src = TempDir::new().expect("src tempdir");
        std::fs::create_dir(with_src.path().join("src")).expect("create src");
        run_task_watch_in("omg-missing-watch-task", &[], with_src.path(), false)
            .expect("watch setup with src dir");

        rerun_task_in_watch("omg-missing-watch-task", &[]);
    }

    #[tokio::test]
    async fn run_tasks_parallel_covers_single_task_and_multi_task_failure() {
        let single_err = run_tasks_parallel("omg-missing-single-task", &[])
            .await
            .expect_err("single missing task must fail");
        assert!(!single_err.to_string().is_empty());

        let multi_err = run_tasks_parallel("omg-missing-task-a,omg-missing-task-b", &[])
            .await
            .expect_err("multiple missing tasks must fail");
        assert!(multi_err.to_string().contains("Some tasks failed"));
    }
}
