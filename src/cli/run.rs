use crate::cli::{CliContext, LocalCommandRunner};
use crate::core::task_runner;
use anyhow::Result;

pub struct RunCommand {
    pub task: String,
    pub args: Vec<String>,
    pub watch: bool,
    pub parallel: bool,
    pub using: Option<String>,
    pub all: bool,
}

pub async fn execute_run(
    task: &str,
    args: &[String],
    watch: bool,
    parallel: bool,
    using: Option<&str>,
    all: bool,
) -> Result<()> {
    if watch {
        task_runner::run_task_watch(task, args)?;
    } else if parallel {
        task_runner::run_tasks_parallel(task, args).await?;
    } else {
        task_runner::run_task_advanced(task, args, using, all)?;
    }
    Ok(())
}

impl LocalCommandRunner for RunCommand {
    async fn execute(&self, _ctx: &CliContext) -> Result<()> {
        execute_run(
            &self.task,
            &self.args,
            self.watch,
            self.parallel,
            self.using.as_deref(),
            self.all,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn execute_run_watch_dispatches_to_task_runner_validation() {
        let err = execute_run("--invalid-watch-task", &[], true, false, None, false)
            .await
            .expect_err("invalid watch task name must fail");
        assert!(err.to_string().contains("Invalid task name"));
    }
}
