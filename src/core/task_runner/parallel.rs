//! Run a bounded set of blocking tasks on Tokio workers.

use anyhow::{Context, Result};

use super::run_task;
use crate::cli::style;

pub(super) const MAX_PARALLEL_TASKS: usize = 16;

pub(super) fn parse_parallel_task_names(tasks: &str) -> Result<Vec<String>> {
    let task_names = tasks
        .split(',')
        .map(str::trim)
        .map(str::to_string)
        .collect::<Vec<_>>();
    if task_names.iter().any(String::is_empty) {
        anyhow::bail!("Parallel task names must not be empty");
    }
    if task_names.len() > MAX_PARALLEL_TASKS {
        anyhow::bail!(
            "At most {MAX_PARALLEL_TASKS} parallel tasks are allowed (received {})",
            task_names.len()
        );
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
