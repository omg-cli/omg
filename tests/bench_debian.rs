#[cfg(any(feature = "debian", feature = "debian-pure"))]
use omg_lib::daemon::handlers::DaemonState;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use omg_lib::daemon::protocol::Request;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use omg_lib::package_managers::debian_db;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use serial_test::serial;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use std::sync::Arc;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
use std::time::Instant;

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[derive(Debug, Serialize)]
struct BenchMetric {
    operation: String,
    mode: String,
    iterations: u32,
    total_ms: f64,
    avg_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[derive(Debug, Serialize)]
struct BenchReport {
    distro: String,
    iterations: u32,
    metrics: Vec<BenchMetric>,
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[derive(Debug, Deserialize)]
struct BaselineMetric {
    operation: String,
    mode: String,
    avg_ms: f64,
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[derive(Debug, Deserialize)]
struct BaselineReport {
    metrics: Vec<BaselineMetric>,
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn summarize(operation: &str, mode: &str, samples_ms: &[f64]) -> BenchMetric {
    let total_ms: f64 = samples_ms.iter().sum();
    let min_ms = samples_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max_ms = samples_ms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let iterations = u32::try_from(samples_ms.len()).unwrap_or(0);
    let avg_ms = if iterations == 0 {
        0.0
    } else {
        total_ms / f64::from(iterations)
    };

    BenchMetric {
        operation: operation.to_string(),
        mode: mode.to_string(),
        iterations,
        total_ms,
        avg_ms,
        min_ms,
        max_ms,
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn maybe_write_report(report: &BenchReport) {
    if !matches!(std::env::var("OMG_BENCH_WRITE_JSON"), Ok(v) if v == "1") {
        return;
    }

    let output_path = std::env::var("OMG_BENCH_JSON_OUT")
        .unwrap_or_else(|_| "target/bench/debian-matrix.json".to_string());
    let path = std::path::PathBuf::from(&output_path);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("Failed to create benchmark report directory");
    }

    let json = serde_json::to_string_pretty(report).expect("Failed to serialize benchmark report");
    std::fs::write(path, json).expect("Failed to write benchmark report");
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn maybe_check_baseline(report: &BenchReport) {
    let baseline_path = match std::env::var("OMG_BENCH_BASELINE_JSON") {
        Ok(path) if !path.is_empty() => path,
        _ => return,
    };

    let multiplier = match std::env::var("OMG_BENCH_REGRESSION_MULTIPLIER") {
        Ok(raw) => {
            let parsed = raw
                .parse::<f64>()
                .expect("OMG_BENCH_REGRESSION_MULTIPLIER must be a number");
            assert!(
                parsed.is_finite() && parsed >= 1.0,
                "OMG_BENCH_REGRESSION_MULTIPLIER must be finite and at least 1.0"
            );
            parsed
        }
        Err(_) => 2.0,
    };

    let baseline_content =
        std::fs::read_to_string(&baseline_path).expect("Failed to read benchmark baseline file");
    let baseline: BaselineReport =
        serde_json::from_str(&baseline_content).expect("Failed to parse benchmark baseline JSON");

    for current in &report.metrics {
        if current.mode != "warm" {
            continue;
        }

        let base = baseline
            .metrics
            .iter()
            .find(|metric| metric.operation == current.operation && metric.mode == current.mode)
            .unwrap_or_else(|| {
                panic!(
                    "Benchmark baseline is missing {}:{}",
                    current.operation, current.mode
                )
            });

        let allowed = base.avg_ms * multiplier;
        assert!(
            current.avg_ms <= allowed,
            "Benchmark regression detected for {}:{} avg={:.4}ms baseline={:.4}ms allowed={:.4}ms (x{multiplier:.2})",
            current.operation,
            current.mode,
            current.avg_ms,
            base.avg_ms,
            allowed
        );
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn validate_search_sample(
    response: &omg_lib::daemon::protocol::Response,
    expected_id: u64,
) -> Result<(), &'static str> {
    use omg_lib::daemon::protocol::{Response, ResponseResult};
    match response {
        Response::Success {
            id,
            result: ResponseResult::DebianSearch(packages),
        } if *id == expected_id
            && packages
                .iter()
                .any(|package| package.name == "apt" && !package.version.is_empty()) =>
        {
            Ok(())
        }
        _ => {
            Err("Benchmark search must return the matching request's Debian results including apt")
        }
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[test]
fn benchmark_search_samples_accept_matching_apt_results() {
    use omg_lib::daemon::protocol::{PackageInfo, Response, ResponseResult, WirePackageSource};
    let response = Response::Success {
        id: 42,
        result: ResponseResult::DebianSearch(vec![PackageInfo {
            name: "apt".into(),
            version: "2.9".into(),
            description: "fixture".into(),
            source: WirePackageSource::Official,
        }]),
    };
    assert!(validate_search_sample(&response, 42).is_ok());
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[test]
fn benchmark_search_samples_reject_errors_empty_and_wrong_identity() {
    use omg_lib::daemon::protocol::{PackageInfo, Response, ResponseResult, WirePackageSource};
    let invalid = [
        Response::Error {
            id: 1,
            code: -32603,
            message: "fixture error".into(),
        },
        Response::Success {
            id: 1,
            result: ResponseResult::DebianSearch(vec![]),
        },
        Response::Success {
            id: 2,
            result: ResponseResult::DebianSearch(vec![PackageInfo {
                name: "apt".into(),
                version: "2.9".into(),
                description: "fixture".into(),
                source: WirePackageSource::Official,
            }]),
        },
        Response::Success {
            id: 1,
            result: ResponseResult::Ping("pong".into()),
        },
    ];
    for response in invalid {
        assert!(
            validate_search_sample(&response, 1).is_err(),
            "Accepted {response:?}"
        );
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
#[test]
#[serial]
fn bench_debian_deterministic_matrix() {
    use omg_lib::daemon::handlers::handle_request;
    use omg_lib::package_managers::debian_db::resolver::DependencyResolver;
    use omg_lib::package_managers::debian_db::transaction;

    const WARM_ITERS: u32 = 48;

    let temp_dir = tempfile::tempdir().unwrap();
    let temp_path = temp_dir.path().to_str().unwrap().to_string();

    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", Some("true")),
            ("OMG_TEST_DISTRO", Some("debian")),
            ("OMG_DATA_DIR", Some(temp_path.as_str())),
            ("OMG_DAEMON_DATA_DIR", Some(temp_path.as_str())),
        ],
        || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let state = Arc::new(DaemonState::new().unwrap());

                let mut cold_search = Vec::new();
                let mut warm_search = Vec::new();
                let mut cold_info = Vec::new();
                let mut warm_info = Vec::new();
                let mut cold_install_dry_run = Vec::new();
                let mut warm_install_dry_run = Vec::new();

                let start = Instant::now();
                let req = Request::DebianSearch {
                    id: 1,
                    query: "apt".to_string(),
                    limit: Some(10),
                };
                let response = handle_request(state.clone(), req).await;
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                validate_search_sample(&response, 1)
                    .expect("Cold search sample failed its output contract");
                cold_search.push(elapsed);

                for i in 0..WARM_ITERS {
                    let start = Instant::now();
                    let req = Request::DebianSearch {
                        id: 1000 + u64::from(i),
                        query: "apt".to_string(),
                        limit: Some(10),
                    };
                    let response = handle_request(state.clone(), req).await;
                    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                    validate_search_sample(&response, 1000 + u64::from(i))
                        .expect("Warm search sample failed its output contract");
                    warm_search.push(elapsed);
                }

                let start = Instant::now();
                let info_cold = debian_db::get_info_fast("apt").unwrap();
                cold_info.push(start.elapsed().as_secs_f64() * 1000.0);
                assert!(info_cold.is_some(), "Expected apt package info to exist");

                for _ in 0..WARM_ITERS {
                    let start = Instant::now();
                    let info = debian_db::get_info_fast("apt").unwrap();
                    assert!(info.is_some(), "Expected apt package info to exist");
                    warm_info.push(start.elapsed().as_secs_f64() * 1000.0);
                }

                let fixture_available = vec![
                    debian_db::DebianPackage {
                        name: "bench-app".to_string(),
                        version: "2.0.0-1".to_string(),
                        description: "Benchmark application".to_string(),
                        section: "utils".to_string(),
                        priority: "optional".to_string(),
                        installed_size: 256 * 1024,
                        maintainer: "Bench <bench@example.invalid>".to_string(),
                        architecture: "amd64".to_string(),
                        depends: vec!["bench-lib (>= 1.0)".to_string()],
                        filename: "pool/main/b/bench-app/bench-app_2.0.0-1_amd64.deb".to_string(),
                        size: 64 * 1024,
                        sha256: "0".repeat(64),
                        homepage: String::new(),
                        component: "main".to_string(),
                        suite: "stable".to_string(),
                        source_key: "fixture".to_string(),
                    },
                    debian_db::DebianPackage {
                        name: "bench-lib".to_string(),
                        version: "1.2.0-1".to_string(),
                        description: "Benchmark library".to_string(),
                        section: "libs".to_string(),
                        priority: "optional".to_string(),
                        installed_size: 128 * 1024,
                        maintainer: "Bench <bench@example.invalid>".to_string(),
                        architecture: "amd64".to_string(),
                        depends: vec!["apt".to_string()],
                        filename: "pool/main/b/bench-lib/bench-lib_1.2.0-1_amd64.deb".to_string(),
                        size: 32 * 1024,
                        sha256: "1".repeat(64),
                        homepage: String::new(),
                        component: "main".to_string(),
                        suite: "stable".to_string(),
                        source_key: "fixture".to_string(),
                    },
                    debian_db::DebianPackage {
                        name: "apt".to_string(),
                        version: "2.6.1".to_string(),
                        description: "Debian package manager".to_string(),
                        section: "admin".to_string(),
                        priority: "important".to_string(),
                        installed_size: 4 * 1024 * 1024,
                        maintainer: "APT <apt@example.invalid>".to_string(),
                        architecture: "amd64".to_string(),
                        depends: Vec::new(),
                        filename: "pool/main/a/apt/apt_2.6.1_amd64.deb".to_string(),
                        size: 1024 * 1024,
                        sha256: "2".repeat(64),
                        homepage: String::new(),
                        component: "main".to_string(),
                        suite: "stable".to_string(),
                        source_key: "fixture".to_string(),
                    },
                ];
                let fixture_installed = debian_db::list_installed_fast().unwrap();

                let start = Instant::now();
                let mut cold_resolver = DependencyResolver::from_state(
                    fixture_available.clone(),
                    fixture_installed.clone(),
                );
                cold_resolver.add_package("bench-app").unwrap();
                let cold_result = cold_resolver.resolve().unwrap();
                let cold_plan = transaction::dry_run(&cold_result);
                cold_install_dry_run.push(start.elapsed().as_secs_f64() * 1000.0);
                assert!(
                    cold_result.to_install.contains(&"bench-app".to_string())
                        && cold_result.to_install.contains(&"bench-lib".to_string()),
                    "Expected nonempty transitive install plan, got {:?}",
                    cold_result.to_install
                );
                assert!(!cold_plan.is_empty(), "Expected nonempty dry-run output");

                for _ in 0..WARM_ITERS {
                    let start = Instant::now();
                    let mut resolver = DependencyResolver::from_state(
                        fixture_available.clone(),
                        fixture_installed.clone(),
                    );
                    resolver.add_package("bench-app").unwrap();
                    let result = resolver.resolve().unwrap();
                    let plan = transaction::dry_run(&result);
                    warm_install_dry_run.push(start.elapsed().as_secs_f64() * 1000.0);
                    assert_eq!(result.to_install.len(), 2);
                    assert!(!plan.is_empty());
                }

                let metrics = vec![
                    summarize("search", "cold", &cold_search),
                    summarize("search", "warm", &warm_search),
                    summarize("info", "cold", &cold_info),
                    summarize("info", "warm", &warm_info),
                    summarize("install_dry_run", "cold", &cold_install_dry_run),
                    summarize("install_dry_run", "warm", &warm_install_dry_run),
                ];

                for metric in &metrics {
                    println!(
                        "{}:{} avg={:.4}ms min={:.4}ms max={:.4}ms n={}",
                        metric.operation,
                        metric.mode,
                        metric.avg_ms,
                        metric.min_ms,
                        metric.max_ms,
                        metric.iterations
                    );
                }

                let report = BenchReport {
                    distro: "debian".to_string(),
                    iterations: WARM_ITERS,
                    metrics,
                };
                maybe_write_report(&report);
                maybe_check_baseline(&report);

                let warm_search_avg = report
                    .metrics
                    .iter()
                    .find(|m| m.operation == "search" && m.mode == "warm")
                    .map_or(999.0, |m| m.avg_ms);
                let warm_info_avg = report
                    .metrics
                    .iter()
                    .find(|m| m.operation == "info" && m.mode == "warm")
                    .map_or(999.0, |m| m.avg_ms);
                let warm_dry_run_avg = report
                    .metrics
                    .iter()
                    .find(|m| m.operation == "install_dry_run" && m.mode == "warm")
                    .map_or(999.0, |m| m.avg_ms);

                assert!(
                    warm_search_avg < 40.0,
                    "Warm Debian search avg should be <40ms, got {warm_search_avg:.4}ms"
                );
                assert!(
                    warm_info_avg < 40.0,
                    "Warm Debian info avg should be <40ms, got {warm_info_avg:.4}ms"
                );
                assert!(
                    warm_dry_run_avg < 200.0,
                    "Warm Debian install dry-run avg should be <200ms, got {warm_dry_run_avg:.4}ms"
                );
            });
        },
    );
}
