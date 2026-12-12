//! Watch project sources and debounce task reruns.

use std::path::Path;

use anyhow::Result;

use super::run_task;
use crate::cli::style;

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
            )
        )
    })
}

/// Run a task in watch mode - re-run on file changes
///
/// Synchronous and blocking by design: the process lives in the watch loop.
pub fn run_task_watch(task_name: &str, extra_args: &[String]) -> Result<()> {
    use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc::channel;
    use std::time::Duration;

    println!(
        "{} Watch mode: {} (Ctrl+C to stop)\n",
        style::runtime("OMG"),
        style::package(task_name)
    );

    // Initial run; surface failures in watch mode instead of discarding them.
    if let Err(error) = run_task(task_name, extra_args) {
        eprintln!("{} Task failed: {error}", style::caution("!"));
    }

    // Set up file watcher. Events under build-artifact/VCS directories are
    // dropped: without this filter, watching a project root turns `target/`
    // writes from the triggered task itself into an event storm and a
    // self-sustaining rebuild loop.
    let (tx, rx) = channel();
    let mut watcher = RecommendedWatcher::new(
        move |res: std::result::Result<notify::Event, notify::Error>| {
            if let Ok(event) = res {
                // Mixed-path events (for example a rename from source into an
                // output directory) still matter when any path is outside the
                // ignored trees.
                let ignored = !event.paths.is_empty()
                    && event.paths.iter().all(|path| is_ignored_watch_path(path));
                if !ignored {
                    let _ = tx.send(event);
                }
            }
        },
        Config::default().with_poll_interval(Duration::from_millis(500)),
    )?;

    let current_dir = std::env::current_dir()?;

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
            .watch(&current_dir, RecursiveMode::Recursive)
            .map_err(|error| {
                anyhow::anyhow!("Failed to watch {}: {error}", current_dir.display())
            })?;
    }

    println!("  {} Watching for changes...\n", style::dim("→"));

    process_watch_events(&rx, Duration::from_millis(300), || {
        rerun_task_in_watch(task_name, extra_args);
    });
    Ok(())
}

pub(super) fn process_watch_events<T>(
    receiver: &std::sync::mpsc::Receiver<T>,
    debounce: std::time::Duration,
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
