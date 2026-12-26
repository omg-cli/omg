//! Watch mode and parallel task execution orchestration.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use super::{run_task, run_task_in, validate_task_name};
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
    run_task_watch_with(
        task_name,
        extra_args,
        std::env::current_dir,
        setup_watcher,
        Duration::from_millis(300),
    )
}

fn run_task_watch_with<W>(
    task_name: &str,
    extra_args: &[String],
    current_dir: impl FnOnce() -> std::io::Result<std::path::PathBuf>,
    watch: impl FnOnce(&Path) -> Result<(W, std::sync::mpsc::Receiver<()>)>,
    debounce: Duration,
) -> Result<()> {
    // Fail fast on invalid task names instead of watching forever for a task
    // that can never pass validation.
    validate_task_name(task_name)?;
    let current_dir = current_dir()?;

    println!(
        "{} Watch mode: {} (Ctrl+C to stop)\n",
        style::runtime("OMG"),
        style::package(task_name)
    );

    let (_watcher, rx) = watch(&current_dir)?;

    // Subscribe first so edits during the initial run queue a follow-up.
    if let Err(error) = run_task_in(&current_dir, task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }
    println!("  {} Watching for changes...\n", style::dim("→"));

    process_watch_events(&rx, debounce, || {
        println!(
            "\n{} File changed, re-running {}...\n",
            style::caution("→"),
            style::accent(task_name)
        );
        if let Err(error) = run_task_in(&current_dir, task_name, extra_args) {
            eprintln!("{} Task failed: {error}", style::caution("!"));
        }
    });
    Ok(())
}

fn handle_watch_event(
    watch_root: &Path,
    tx: &std::sync::mpsc::SyncSender<()>,
    res: std::result::Result<notify::Event, notify::Error>,
) {
    match res {
        Ok(event) if should_rerun(watch_root, &event) => {
            let _ = tx.try_send(());
        }
        Ok(_) => {}
        Err(error) => eprintln!("{} Watch error: {error}", style::caution("!")),
    }
}

fn watch_source_dirs(
    current_dir: &Path,
    mut watch_path: impl FnMut(&Path) -> std::result::Result<(), notify::Error>,
) -> Result<()> {
    // Watch conventional source directories. Only when none exist do we fall
    // back to the project root (with the noise filter above as protection).
    let watch_dirs = ["src", "lib", "app", "pages", "components", "tests"];
    let mut watched_any = false;
    for dir in watch_dirs {
        let path = current_dir.join(dir);
        if !path.exists() {
            continue;
        }
        match watch_path(&path) {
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
        watch_path(current_dir).map_err(|error| {
            anyhow::anyhow!("Failed to watch {}: {error}", current_dir.display())
        })?;
    }
    Ok(())
}

fn setup_watcher(
    current_dir: &Path,
) -> Result<(notify::RecommendedWatcher, std::sync::mpsc::Receiver<()>)> {
    use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc::sync_channel;

    let watch_root = current_dir.to_path_buf();

    // Set up file watcher. Events under build-artifact/VCS directories relative
    // to the project root are dropped, and notifications coalesce into a single
    // pending trigger so slow jobs cannot accumulate unbounded event queues.
    let (tx, rx) = sync_channel::<()>(1);
    let config = Config::default().with_poll_interval(Duration::from_millis(500));
    let mut watcher =
        RecommendedWatcher::new(move |res| handle_watch_event(&watch_root, &tx, res), config)?;

    watch_source_dirs(current_dir, |path| {
        watcher.watch(path, RecursiveMode::Recursive)
    })?;

    Ok((watcher, rx))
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

    collect_parallel_results(handles).await
}

async fn collect_parallel_results(
    handles: Vec<tokio::task::JoinHandle<(String, Result<()>)>>,
) -> Result<()> {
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
    #[serial_test::serial]
    fn watch_setup_covers_source_subdir_root_fallback_and_missing_dir() {
        let root_only = TempDir::new().expect("root tempdir");
        let (watcher, _rx) =
            setup_watcher(root_only.path()).expect("watch setup with root fallback");
        drop(watcher);

        let with_src = TempDir::new().expect("src tempdir");
        std::fs::create_dir(with_src.path().join("src")).expect("create src");
        let (watcher, rx) = setup_watcher(with_src.path()).expect("watch setup with src dir");
        std::fs::write(with_src.path().join("src/trigger.rs"), "fn main() {}\n")
            .expect("write trigger");
        let _ = rx.recv_timeout(Duration::from_secs(2));
        drop(watcher);

        // Missing root directory fails watcher.watch on the root fallback.
        let missing = root_only.path().join("no-such-dir");
        assert!(setup_watcher(&missing).is_err());

        // Exercise should_rerun filtering and handle_watch_event across all outcomes.
        let valid_event =
            notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(root_only.path().join("src/main.rs"));
        let ignored_event =
            notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(root_only.path().join("target/debug/out"));
        assert!(should_rerun(root_only.path(), &valid_event));
        assert!(!should_rerun(root_only.path(), &ignored_event));

        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        handle_watch_event(root_only.path(), &tx, Ok(valid_event));
        assert!(rx.try_recv().is_ok());
        handle_watch_event(root_only.path(), &tx, Ok(ignored_event));
        assert!(rx.try_recv().is_err());
        handle_watch_event(
            root_only.path(),
            &tx,
            Err(notify::Error::generic("simulated watch error")),
        );

        // Exercise watch_source_dirs error logging and fallback to project root.
        watch_source_dirs(with_src.path(), |path| {
            if path.ends_with("src") {
                Err(notify::Error::generic("simulated src watch error"))
            } else {
                Ok(())
            }
        })
        .expect("root fallback succeeds when src watch fails");

        // Exercise run_task_watch validation entry point and full watch loop.
        assert!(run_task_watch("invalid;task", &[]).is_err());
        run_task_watch_with(
            "omg-missing-watch-task",
            &[],
            || Ok(root_only.path().to_path_buf()),
            |_| {
                let (event_tx, event_rx) = std::sync::mpsc::sync_channel(1);
                event_tx.send(()).expect("queue watch rerun");
                drop(event_tx);
                Ok(((), event_rx))
            },
            Duration::from_millis(1),
        )
        .expect("watch loop completes when watcher channel closes");

        #[cfg(target_os = "linux")]
        {
            let original = std::env::current_dir().expect("orig cwd");
            let deleted = TempDir::new().expect("deleted cwd");
            let deleted_path = deleted.path().to_path_buf();
            std::env::set_current_dir(&deleted_path).expect("chdir");
            drop(deleted);
            assert!(run_task_watch("build", &[]).is_err());
            std::env::set_current_dir(&original).expect("restore cwd");
        }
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

        let panicked = tokio::task::spawn_blocking(|| -> (String, Result<()>) {
            panic!("simulated parallel task panic");
        });
        let panic_err = collect_parallel_results(vec![panicked])
            .await
            .expect_err("panicked task must fail");
        assert!(panic_err.to_string().contains("Some tasks failed"));
    }
}
