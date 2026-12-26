//! Performance benchmarks for core package operations
//!
//! These benchmarks measure the performance of critical operations
//! to ensure Phase 3 architectural changes haven't introduced regressions.

use criterion::{Criterion, criterion_group, criterion_main};

#[cfg(feature = "arch")]
use omg_lib::package_managers;

/// Benchmark explicit package listing
#[cfg(feature = "arch")]
fn bench_explicit(c: &mut Criterion) {
    let mut group = c.benchmark_group("explicit");
    group.measurement_time(std::time::Duration::from_secs(10));

    let baseline_explicit = package_managers::list_explicit_fast()
        .expect("list_explicit_fast must succeed before benchmarking");
    assert!(
        !baseline_explicit.is_empty(),
        "list_explicit_fast should return installed packages in benchmark environment"
    );

    group.bench_function("list_explicit_fast", |b| {
        b.iter(|| {
            let packages = package_managers::list_explicit_fast()
                .expect("list_explicit_fast failed during benchmark");
            std::hint::black_box(packages);
        });
    });

    group.finish();
}

#[cfg(not(feature = "arch"))]
fn bench_explicit(_c: &mut Criterion) {
    eprintln!("Skipping explicit benchmarks - arch feature not enabled");
}

/// Benchmark unified search operations
#[cfg(feature = "arch")]
fn bench_unified_search(c: &mut Criterion) {
    let mut group = c.benchmark_group("unified_search");
    group.measurement_time(std::time::Duration::from_secs(10));

    let search_terms = vec!["rust", "python", "vim"];

    for term in search_terms {
        let baseline = package_managers::alpm_direct::search_sync(term).unwrap_or_else(|e| {
            panic!("search_sync({term:?}) must succeed before benchmarking: {e}")
        });
        assert!(
            !baseline.is_empty(),
            "search_sync({term:?}) should return at least one result"
        );

        group.bench_with_input(
            criterion::BenchmarkId::new("search_sync", term),
            &term,
            |b, &term| {
                b.iter(|| {
                    let results =
                        package_managers::alpm_direct::search_sync(std::hint::black_box(term))
                            .expect("search_sync failed during benchmark");
                    std::hint::black_box(results);
                });
            },
        );
    }

    group.finish();
}

#[cfg(not(feature = "arch"))]
fn bench_unified_search(_c: &mut Criterion) {
    eprintln!("Skipping unified search benchmarks - arch feature not enabled");
}

criterion_group!(package_ops, bench_explicit, bench_unified_search,);
criterion_main!(package_ops);
