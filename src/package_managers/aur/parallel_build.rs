use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::task::JoinSet;

use super::{AurClient, client::AuthorizedBuild};

#[derive(Debug, Clone)]
pub struct BuildJob {
    /// AUR package base to clone and build.
    pub package: String,
    /// Split-package outputs from this base that should be installed.
    pub outputs: Vec<String>,
    /// Other package bases in this update set that must finish first.
    pub dependencies: Vec<String>,
}

impl BuildJob {
    #[must_use]
    pub fn new(package: String, dependencies: Vec<String>) -> Self {
        Self {
            outputs: vec![package.clone()],
            package,
            dependencies,
        }
    }

    #[must_use]
    pub fn for_package_base(
        package_base: String,
        mut outputs: Vec<String>,
        mut dependencies: Vec<String>,
    ) -> Self {
        outputs.sort();
        outputs.dedup();
        dependencies.sort();
        dependencies.dedup();
        Self {
            package: package_base,
            outputs,
            dependencies,
        }
    }
}

#[derive(Debug, Default)]
pub struct ParallelBuildSummary {
    succeeded_outputs: Vec<String>,
    failed_outputs: usize,
    skipped_outputs: Vec<String>,
    failures: Vec<(String, anyhow::Error)>,
}

impl ParallelBuildSummary {
    #[must_use]
    pub fn succeeded_output_count(&self) -> usize {
        self.succeeded_outputs.len()
    }

    #[must_use]
    pub fn succeeded_outputs(&self) -> &[String] {
        &self.succeeded_outputs
    }

    #[must_use]
    pub fn failed_output_count(&self) -> usize {
        self.failed_outputs
    }

    #[must_use]
    pub fn skipped_output_count(&self) -> usize {
        self.skipped_outputs.len()
    }

    pub fn failures(&self) -> impl Iterator<Item = (&str, &anyhow::Error)> {
        self.failures
            .iter()
            .map(|(package_base, error)| (package_base.as_str(), error))
    }

    #[must_use]
    pub fn skipped_outputs(&self) -> &[String] {
        &self.skipped_outputs
    }

    fn record_job_result(&mut self, job: &BuildJob, result: Result<()>) {
        match result {
            Ok(()) => self.succeeded_outputs.extend(job.outputs.iter().cloned()),
            Err(error) => {
                self.failed_outputs += job.outputs.len();
                self.failures.push((job.package.clone(), error));
            }
        }
    }

    fn record_install(&mut self, jobs: &[&BuildJob], result: Result<()>) {
        if let Err(error) = result {
            self.failed_outputs += jobs.iter().map(|job| job.outputs.len()).sum::<usize>();
            let bases = jobs
                .iter()
                .map(|job| job.package.as_str())
                .collect::<Vec<_>>();
            self.failures
                .push((bases.join(", "), error.context("AUR installation failed")));
            return;
        }
        for job in jobs {
            self.record_job_result(job, Ok(()));
        }
    }

    fn record_skipped(&mut self, job: &BuildJob) {
        self.skipped_outputs.extend(job.outputs.iter().cloned());
    }

    fn merge(&mut self, mut other: Self) {
        self.succeeded_outputs.append(&mut other.succeeded_outputs);
        self.failed_outputs += other.failed_outputs;
        self.skipped_outputs.append(&mut other.skipped_outputs);
        self.failures.append(&mut other.failures);
    }
}

pub struct ParallelBuilder {
    client: Arc<AurClient>,
    max_concurrent: usize,
}

impl ParallelBuilder {
    /// A zero concurrency limit runs builds serially.
    #[must_use]
    pub fn new(client: Arc<AurClient>, max_concurrent: usize) -> Self {
        Self {
            client,
            max_concurrent: max_concurrent.max(1),
        }
    }

    pub async fn build_packages(&self, jobs: Vec<BuildJob>) -> Result<ParallelBuildSummary> {
        self.build_packages_with(
            jobs,
            crate::core::caps::can_write_pacman_db(),
            crate::core::sudoloop::can_use_sudoloop(),
            Self::authorize_parallel_job,
        )
        .await
    }

    fn authorize_parallel_job<'a>(
        client: &'a AurClient,
        job: &'a BuildJob,
    ) -> futures::future::BoxFuture<'a, Result<AuthorizedBuild>> {
        Box::pin(client.authorize_package_outputs(&job.package, &job.outputs))
    }

    async fn build_packages_with<A>(
        &self,
        jobs: Vec<BuildJob>,
        can_write_db: bool,
        can_use_sudoloop: bool,
        mut authorize: A,
    ) -> Result<ParallelBuildSummary>
    where
        A: for<'a> FnMut(
            &'a AurClient,
            &'a BuildJob,
        ) -> futures::future::BoxFuture<'a, Result<AuthorizedBuild>>,
    {
        if jobs.is_empty() {
            return Ok(ParallelBuildSummary::default());
        }
        Self::validate_unique_jobs(&jobs)?;

        // PKGBUILD review blocks on interactive input; without a terminal it
        // would fail only after cloning and dependency resolution work.
        // Decide that up front, before any network or filesystem side effect.
        if self.client.requires_interactive_review() && !self.client.is_attended() {
            anyhow::bail!(
                "AUR PKGBUILD review is enabled, but this session has no interactive terminal. Run in an interactive terminal to review each PKGBUILD, or set aur.review_pkgbuild=false if you accept unreviewed AUR code."
            );
        }

        let dep_graph = Self::build_dependency_graph(&jobs);
        let build_levels = Self::topological_levels(&dep_graph)?;
        let jobs_by_package: HashMap<String, BuildJob> = jobs
            .into_iter()
            .map(|job| (job.package.clone(), job))
            .collect();

        let mut authorized_jobs = HashMap::with_capacity(jobs_by_package.len());
        for package in build_levels.iter().flatten() {
            let job = jobs_by_package
                .get(package)
                .with_context(|| format!("Missing build job for package base '{package}'"))?;
            let authorized = authorize(&self.client, job).await?;
            authorized_jobs.insert(package.clone(), authorized);
        }

        self.preacquire_if_needed(
            can_write_db,
            &jobs_by_package
                .values()
                .next()
                .expect("invariant: jobs checked non-empty above")
                .package,
        )
        .await?;

        let sudoloop = Self::maybe_start_sudoloop(can_use_sudoloop);

        tracing::info!(
            "Building {} package base(s) in {} parallel wave(s)",
            jobs_by_package.len(),
            build_levels.len()
        );

        self.execute_build_waves(
            &build_levels,
            &jobs_by_package,
            &mut authorized_jobs,
            sudoloop,
        )
        .await
    }

    async fn execute_build_waves(
        &self,
        build_levels: &[Vec<String>],
        jobs_by_package: &HashMap<String, BuildJob>,
        authorized_jobs: &mut HashMap<String, AuthorizedBuild>,
        sudoloop: Option<Arc<crate::core::sudoloop::SudoLoop>>,
    ) -> Result<ParallelBuildSummary> {
        let mut summary = ParallelBuildSummary::default();
        for (level_idx, level) in build_levels.iter().enumerate() {
            let level_summary = self
                .build_level(
                    level_idx + 1,
                    build_levels.len(),
                    level,
                    jobs_by_package,
                    authorized_jobs,
                    sudoloop.as_ref(),
                )
                .await?;
            let wave_failed = level_summary.failed_output_count() > 0;
            summary.merge(level_summary);

            if wave_failed {
                // Preserve the existing fail-fast dependency behavior. Later
                // waves were not attempted, so none of their outputs can be
                // reported as upgraded.
                for blocked_package in build_levels.iter().skip(level_idx + 1).flatten() {
                    let blocked_job = jobs_by_package.get(blocked_package).with_context(|| {
                        format!("Missing build job for package base '{blocked_package}'")
                    })?;
                    summary.record_skipped(blocked_job);
                }
                break;
            }
        }

        Ok(summary)
    }

    async fn preacquire_if_needed(&self, can_write_db: bool, package: &str) -> Result<()> {
        if !can_write_db {
            self.client
                .preacquire_install_privileges(package, "parallel AUR build")
                .await?;
        }
        Ok(())
    }

    fn maybe_start_sudoloop(can_use: bool) -> Option<Arc<crate::core::sudoloop::SudoLoop>> {
        if can_use {
            tracing::debug!("Starting shared sudoloop for parallel AUR builds");
            Some(Arc::new(crate::core::sudoloop::SudoLoop::start()))
        } else {
            None
        }
    }

    fn finish_wave_install(
        summary: &mut ParallelBuildSummary,
        built_jobs: &[&BuildJob],
        install_result: Result<()>,
    ) -> Result<()> {
        install_result?;
        summary.record_install(built_jobs, Ok(()));
        Ok(())
    }

    fn validate_unique_jobs(jobs: &[BuildJob]) -> Result<()> {
        let mut package_bases = HashSet::with_capacity(jobs.len());
        let mut outputs = HashSet::new();
        for job in jobs {
            anyhow::ensure!(
                package_bases.insert(job.package.as_str()),
                "Duplicate AUR build job for package base '{}'",
                job.package
            );
            for output in &job.outputs {
                anyhow::ensure!(
                    outputs.insert(output.as_str()),
                    "Duplicate AUR build output '{output}'"
                );
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn build_dependency_graph(jobs: &[BuildJob]) -> HashMap<String, HashSet<String>> {
        let mut graph: HashMap<String, HashSet<String>> = HashMap::new();

        let all_packages: HashSet<_> = jobs.iter().map(|j| j.package.as_str()).collect();

        for job in jobs {
            let deps: HashSet<String> = job
                .dependencies
                .iter()
                .filter(|dep| all_packages.contains(dep.as_str()))
                .cloned()
                .collect();

            graph.insert(job.package.clone(), deps);
        }

        graph
    }

    pub fn topological_levels(
        graph: &HashMap<String, HashSet<String>>,
    ) -> Result<Vec<Vec<String>>> {
        let mut levels: Vec<Vec<String>> = Vec::new();
        let mut remaining: HashSet<String> = graph.keys().cloned().collect();
        let mut satisfied: HashSet<String> = HashSet::new();

        while !remaining.is_empty() {
            let mut current_level: Vec<String> = remaining
                .iter()
                .filter(|pkg| {
                    graph
                        .get(*pkg)
                        .is_none_or(|deps| deps.iter().all(|dep| satisfied.contains(dep)))
                })
                .cloned()
                .collect();

            if current_level.is_empty() {
                let cycle_packages: Vec<_> = remaining.iter().take(5).cloned().collect();
                anyhow::bail!("Circular dependency detected in AUR packages: {cycle_packages:?}");
            }

            current_level.sort();

            for pkg in &current_level {
                remaining.remove(pkg);
                satisfied.insert(pkg.clone());
            }

            levels.push(current_level);
        }

        Ok(levels)
    }

    /// Wave concurrency for a level. Clamped to >= 1: a zero limit would
    /// spawn no tasks and silently report success without building anything.
    #[must_use]
    fn concurrency_for_level(max_concurrent: usize, level_len: usize) -> usize {
        max_concurrent.max(1).min(level_len)
    }

    pub(super) async fn build_level(
        &self,
        level_num: usize,
        total_levels: usize,
        packages: &[String],
        jobs: &HashMap<String, BuildJob>,
        authorized_jobs: &mut HashMap<String, AuthorizedBuild>,
        sudoloop: Option<&Arc<crate::core::sudoloop::SudoLoop>>,
    ) -> Result<ParallelBuildSummary> {
        self.build_level_with(
            level_num,
            total_levels,
            packages,
            jobs,
            authorized_jobs,
            sudoloop,
            Self::run_authorized_job,
        )
        .await
    }

    fn run_authorized_job(
        client: Arc<AurClient>,
        authorized: AuthorizedBuild,
        sudoloop: Option<Arc<crate::core::sudoloop::SudoLoop>>,
    ) -> futures::future::BoxFuture<'static, Result<super::client::BuiltPackages>> {
        Box::pin(async move {
            client
                .install_authorized_package_outputs(authorized, sudoloop.as_deref())
                .await
        })
    }

    async fn build_level_with<R>(
        &self,
        level_num: usize,
        total_levels: usize,
        packages: &[String],
        jobs: &HashMap<String, BuildJob>,
        authorized_jobs: &mut HashMap<String, AuthorizedBuild>,
        sudoloop: Option<&Arc<crate::core::sudoloop::SudoLoop>>,
        run_job: R,
    ) -> Result<ParallelBuildSummary>
    where
        R: Fn(
            Arc<AurClient>,
            AuthorizedBuild,
            Option<Arc<crate::core::sudoloop::SudoLoop>>,
        ) -> futures::future::BoxFuture<'static, Result<super::client::BuiltPackages>>,
    {
        // Builds within a wave run concurrently. Successful archives install
        // once per wave; INSTALL_LOCK serializes ALPM.
        crate::cli::modern_ui::print_section(&format!(
            "AUR wave {level_num}/{total_levels} ({} package{})",
            packages.len(),
            if packages.len() == 1 { "" } else { "s" }
        ));

        let concurrency = Self::concurrency_for_level(self.max_concurrent, packages.len());

        let mut tasks = JoinSet::new();
        let mut in_flight_jobs = HashMap::new();
        let mut package_iter = packages.iter();
        let mut wave_archives = Vec::new();
        let mut built_jobs = Vec::new();

        // Drain the independent wave even after a failure; aborting a native
        // build's setsid waiter can leave its compiler process group running.
        let mut summary = ParallelBuildSummary::default();
        loop {
            while tasks.len() < concurrency {
                let Some(package) = package_iter.next() else {
                    break;
                };
                let client = Arc::clone(&self.client);
                let task_sudoloop = sudoloop.cloned();
                let job = jobs
                    .get(package)
                    .with_context(|| format!("Missing build job for package base '{package}'"))?;
                let authorized = authorized_jobs.remove(package).with_context(|| {
                    format!("Missing authorization for package base '{package}'")
                })?;

                tracing::info!("Building {} for outputs {:?}", job.package, job.outputs);
                let task = tasks.spawn(run_job(client, authorized, task_sudoloop));
                in_flight_jobs.insert(task.id(), job);
            }

            let Some(result) = tasks.join_next_with_id().await else {
                break;
            };
            let (task_id, build_result) = match result {
                Ok((task_id, build_result)) => (task_id, build_result),
                Err(join_error) => {
                    let task_id = join_error.id();
                    (task_id, Err(join_error.into()))
                }
            };
            let job = in_flight_jobs
                .remove(&task_id)
                .with_context(|| format!("Missing build job for completed task {task_id}"))?;
            let failed = build_result.is_err();
            match build_result {
                Ok(mut archives) => {
                    // Bulk upgrades must preserve each package's existing ALPM
                    // installation reason instead of promoting dependencies to
                    // explicit packages.
                    archives.preserve_installed_reasons();
                    wave_archives.push(archives);
                    built_jobs.push(job);
                }
                Err(error) => summary.record_job_result(job, Err(error)),
            }
            if failed {
                let remaining = tasks.len() + package_iter.len();
                if remaining > 0 {
                    crate::cli::modern_ui::print_warning(&format!(
                        "A build in this wave failed; still waiting on {remaining} remaining build(s) before reporting"
                    ));
                }
            }
        }

        if !wave_archives.is_empty() {
            let archive_count = wave_archives
                .iter()
                .map(super::client::BuiltPackages::len)
                .sum::<usize>();
            crate::cli::modern_ui::print_info(&format!(
                "Installing {} package{}",
                archive_count,
                if archive_count == 1 { "" } else { "s" }
            ));
            let install_result = AurClient::install_built_packages_with_attended(
                &wave_archives,
                sudoloop.map(Arc::as_ref),
                self.client.is_attended(),
            )
            .await;
            Self::finish_wave_install(&mut summary, &built_jobs, install_result)?;
        }

        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_install_preserves_earlier_wave_and_counts_split_outputs() {
        let first = BuildJob::new("first".into(), vec![]);
        let split =
            BuildJob::for_package_base("split".into(), vec!["lib".into(), "docs".into()], vec![]);
        let other = BuildJob::new("other".into(), vec![]);
        let mut summary = ParallelBuildSummary::default();
        summary.record_install(&[&first], Ok(()));
        let mut wave = ParallelBuildSummary::default();
        wave.record_install(
            &[&split, &other],
            Err(anyhow::anyhow!("transaction failed")),
        );
        summary.merge(wave);
        assert_eq!(summary.succeeded_outputs(), &["first"]);
        assert_eq!(summary.failed_output_count(), 3);
        assert_eq!(summary.failures().count(), 1);
    }

    #[test]
    fn test_dependency_graph_simple() {
        let jobs = vec![
            BuildJob::new("a".to_string(), vec![]),
            BuildJob::new(
                "b".to_string(),
                vec!["a".to_string(), "outside".to_string()],
            ),
            BuildJob::new("c".to_string(), vec!["b".to_string()]),
        ];

        let graph = ParallelBuilder::build_dependency_graph(&jobs);

        assert_eq!(graph.get("a").unwrap().len(), 0);
        assert!(graph.get("b").unwrap().contains("a"));
        assert!(graph.get("c").unwrap().contains("b"));
        assert_eq!(
            graph,
            HashMap::from([
                ("a".to_string(), HashSet::new()),
                ("b".to_string(), HashSet::from(["a".to_string()])),
                ("c".to_string(), HashSet::from(["b".to_string()])),
            ])
        );
    }

    #[test]
    fn duplicate_package_base_jobs_are_rejected() {
        let jobs = vec![
            BuildJob::new("shared-base".to_string(), Vec::new()),
            BuildJob::new("shared-base".to_string(), Vec::new()),
        ];

        let error = ParallelBuilder::validate_unique_jobs(&jobs)
            .expect_err("duplicate package bases must not be silently collapsed");
        assert!(
            error.to_string().contains("Duplicate AUR build job"),
            "{error}"
        );
        ParallelBuilder::validate_unique_jobs(&[]).expect("empty jobs are valid");
        ParallelBuilder::validate_unique_jobs(&[
            BuildJob::new("first-base".to_string(), Vec::new()),
            BuildJob::new("second-base".to_string(), Vec::new()),
        ])
        .expect("distinct package bases are valid");
    }

    #[test]
    fn distinct_bases_cannot_claim_the_same_output() {
        let jobs = [
            BuildJob::new("shared".to_owned(), vec![]),
            BuildJob::for_package_base("other".to_owned(), vec!["shared".to_owned()], vec![]),
        ];
        let error = ParallelBuilder::validate_unique_jobs(&jobs).unwrap_err();
        assert_eq!(error.to_string(), "Duplicate AUR build output 'shared'");
    }

    #[test]
    fn test_topological_levels() {
        let mut graph = HashMap::new();
        graph.insert("a".to_string(), HashSet::new());
        graph.insert("b".to_string(), ["a".to_string()].into());
        graph.insert("c".to_string(), ["a".to_string()].into());
        graph.insert("d".to_string(), ["b".to_string(), "c".to_string()].into());

        let levels = ParallelBuilder::topological_levels(&graph).unwrap();

        assert_eq!(levels.len(), 3);
        assert_eq!(levels[0], vec!["a"]);
        assert_eq!(levels[1].len(), 2);
        assert!(levels[1].contains(&"b".to_string()));
        assert!(levels[1].contains(&"c".to_string()));
        assert_eq!(levels[2], vec!["d"]);
    }

    #[test]
    fn test_independent_packages() {
        let mut graph = HashMap::new();
        graph.insert("pkg1".to_string(), HashSet::new());
        graph.insert("pkg2".to_string(), HashSet::new());
        graph.insert("pkg3".to_string(), HashSet::new());

        let levels = ParallelBuilder::topological_levels(&graph).unwrap();

        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0].len(), 3);
        assert_eq!(levels[0], ["pkg1", "pkg2", "pkg3"]);
    }

    #[test]
    fn test_zero_max_concurrent_is_clamped_to_one() {
        // Regression: max_concurrent == 0 used to spawn zero tasks per wave,
        // silently skipping every package while reporting success.
        assert_eq!(ParallelBuilder::concurrency_for_level(0, 5), 1);
        assert_eq!(ParallelBuilder::concurrency_for_level(2, 5), 2);
        assert_eq!(ParallelBuilder::concurrency_for_level(8, 3), 3);
    }

    #[test]
    fn partial_wave_counts_successful_and_failed_outputs_separately() {
        let mut wave = ParallelBuildSummary::default();
        let postgresql = BuildJob::for_package_base(
            "postgresql18".to_string(),
            vec!["postgresql18".to_string(), "postgresql18-libs".to_string()],
            vec![],
        );
        let huggingface = BuildJob::new("python-huggingface-hub-git".to_string(), vec![]);

        wave.record_job_result(&postgresql, Ok(()));
        wave.record_job_result(&huggingface, Err(anyhow::anyhow!("build failed")));
        let mut summary = ParallelBuildSummary::default();
        summary.merge(wave);

        assert_eq!(summary.succeeded_output_count(), 2);
        assert_eq!(summary.failed_output_count(), 1);
        assert_eq!(summary.skipped_output_count(), 0);
        assert_eq!(
            summary
                .failures()
                .map(|(package, error)| (package, error.to_string()))
                .collect::<Vec<_>>(),
            [("python-huggingface-hub-git", "build failed".to_string())]
        );

        let mut second_wave = ParallelBuildSummary::default();
        let tool = BuildJob::new("second-tool".to_string(), vec![]);
        let failed_tool = BuildJob::new("second-failed-tool".to_string(), vec![]);
        second_wave.record_job_result(&tool, Ok(()));
        second_wave.record_job_result(&failed_tool, Err(anyhow::anyhow!("second failure")));
        summary.merge(second_wave);

        assert_eq!(summary.succeeded_output_count(), 3);
        assert_eq!(
            summary.succeeded_outputs(),
            ["postgresql18", "postgresql18-libs", "second-tool"]
        );
        assert_eq!(summary.failed_output_count(), 2);
        assert_eq!(summary.skipped_output_count(), 0);
        assert_eq!(
            summary
                .failures()
                .map(|(package, error)| (package, error.to_string()))
                .collect::<Vec<_>>(),
            [
                ("python-huggingface-hub-git", "build failed".to_string()),
                ("second-failed-tool", "second failure".to_string()),
            ]
        );
    }

    #[test]
    fn failures_and_dependency_skips_remain_distinct() {
        let mut summary = ParallelBuildSummary::default();
        let first = BuildJob::new("first-base".to_string(), vec![]);
        let second = BuildJob::new("second-base".to_string(), vec![]);
        let blocked = BuildJob::for_package_base(
            "blocked-base".to_string(),
            vec!["blocked-one".to_string(), "blocked-two".to_string()],
            vec!["first-base".to_string()],
        );

        summary.record_job_result(&first, Err(anyhow::anyhow!("first failure")));
        summary.record_job_result(&second, Err(anyhow::anyhow!("second failure")));
        summary.record_skipped(&blocked);

        assert_eq!(summary.failed_output_count(), 2);
        assert_eq!(summary.skipped_output_count(), 2);
        assert_eq!(summary.skipped_outputs(), ["blocked-one", "blocked-two"]);
        assert_eq!(
            summary
                .failures()
                .map(|(package, error)| (package, error.to_string()))
                .collect::<Vec<_>>(),
            [
                ("first-base", "first failure".to_string()),
                ("second-base", "second failure".to_string())
            ]
        );
    }

    #[test]
    fn test_circular_dependency_detection() {
        let mut graph = HashMap::new();
        graph.insert("a".to_string(), ["b".to_string()].into());
        graph.insert("b".to_string(), ["a".to_string()].into());

        let result = ParallelBuilder::topological_levels(&graph);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Circular dependency")
        );
    }

    #[tokio::test]
    async fn build_packages_rejects_unattended_interactive_review() {
        let client = AurClient::new()
            .expect("default AUR client")
            .with_attended(false);
        let builder = ParallelBuilder::new(Arc::new(client), 2);
        let error = builder
            .build_packages(vec![BuildJob::new("demo".to_string(), vec![])])
            .await
            .expect_err("unattended review must fail fast");
        assert!(error.to_string().contains("no interactive terminal"));
    }

    #[tokio::test]
    async fn parallel_builder_helpers_cover_sudoloop_preacquire_and_wave_success() {
        assert!(ParallelBuilder::maybe_start_sudoloop(false).is_none());
        let running = ParallelBuilder::maybe_start_sudoloop(true).expect("sudoloop started");
        assert!(running.is_running());
        drop(running);

        let client = Arc::new(AurClient::new().expect("client").with_attended(false));
        let builder = ParallelBuilder::new(client, 2);
        builder
            .preacquire_if_needed(true, "demo")
            .await
            .expect("skip preacquire when db writable");
        let _ = builder.preacquire_if_needed(false, "demo").await;

        let job = BuildJob::new("demo".to_owned(), Vec::new());
        let mut summary = ParallelBuildSummary::default();
        ParallelBuilder::finish_wave_install(&mut summary, &[&job], Ok(()))
            .expect("ok wave install");
        assert_eq!(summary.succeeded_outputs(), &["demo"]);
        assert!(
            ParallelBuilder::finish_wave_install(
                &mut summary,
                &[&job],
                Err(anyhow::anyhow!("install failed")),
            )
            .is_err()
        );

        let empty_wave = builder
            .execute_build_waves(&[Vec::new()], &HashMap::new(), &mut HashMap::new(), None)
            .await
            .expect("empty wave executes cleanly");
        assert_eq!(empty_wave.succeeded_output_count(), 0);

        let bad_job = BuildJob::new("invalid name!".to_owned(), Vec::new());
        assert!(
            ParallelBuilder::authorize_parallel_job(&builder.client, &bad_job)
                .await
                .is_err()
        );

        let empty_result = builder
            .build_packages_with(
                Vec::new(),
                true,
                false,
                ParallelBuilder::authorize_parallel_job,
            )
            .await
            .expect("empty jobs");
        assert_eq!(empty_result.succeeded_output_count(), 0);

        let temp = tempfile::tempdir().expect("tempdir");
        let attended_client = Arc::new(AurClient::test_client_in(temp.path().join("aur"), true));
        let attended_builder = ParallelBuilder::new(attended_client, 1);
        let one_job = BuildJob::new("missing-parallel-pkg".to_owned(), Vec::new());
        let wave_summary = attended_builder
            .build_packages_with(vec![one_job], true, true, |client, job| {
                Box::pin(client.test_authorized_build(&job.package))
            })
            .await
            .expect("build_packages_with executes through execute_build_waves");
        assert_eq!(wave_summary.failed_output_count(), 1);

        // Cover build_level_with Ok(archives) -> preserve_installed_reasons -> install_built_packages_with_attended.
        let unattended_client =
            Arc::new(AurClient::test_client_in(temp.path().join("aur-ok"), false));
        let unattended_builder = ParallelBuilder::new(Arc::clone(&unattended_client), 1);
        let hook_job = BuildJob::new("wave-hook".to_owned(), Vec::new());
        let jobs = HashMap::from([("wave-hook".to_owned(), hook_job)]);
        let mut auths = HashMap::from([(
            "wave-hook".to_owned(),
            unattended_client
                .test_authorized_build("wave-hook")
                .await
                .expect("auth"),
        )]);
        let hook_dir = temp.path().join("hook-archive");
        std::fs::create_dir(&hook_dir).expect("mkdir hook_dir");
        let built = AurClient::test_built_hooked_package(&hook_dir).expect("built hook");
        let built_slot = Arc::new(std::sync::Mutex::new(Some(built)));
        let run_hook = |_, _, _| {
            let built = built_slot
                .lock()
                .expect("lock")
                .take()
                .expect("built package");
            Box::pin(async move { Ok(built) })
                as futures::future::BoxFuture<
                    'static,
                    Result<crate::package_managers::aur::client::BuiltPackages>,
                >
        };
        let err = unattended_builder
            .build_level_with(
                1,
                1,
                &["wave-hook".to_owned()],
                &jobs,
                &mut auths,
                None,
                run_hook,
            )
            .await
            .expect_err("unattended hooked wave archive must fail install");
        assert!(
            err.to_string().contains("attended approval is required"),
            "{err:#}"
        );
    }
}
