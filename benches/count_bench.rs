//! Benchmark package counting operations
//!
//! Tests the performance of optimized counting functions

use criterion::{Criterion, criterion_group, criterion_main};

#[cfg(feature = "arch")]
fn bench_count_operations(c: &mut Criterion) {
    use std::hint::black_box;

    let mut group = c.benchmark_group("count_operations");
    group.measurement_time(std::time::Duration::from_secs(10));

    // Validate all benchmarked paths succeed before timing so fast failures
    // cannot masquerade as performance improvements.
    let baseline_counts = omg_lib::package_managers::alpm_direct::get_counts()
        .expect("get_counts must succeed before benchmarking");
    let baseline_explicit = omg_lib::package_managers::alpm_direct::get_explicit_count_fast()
        .expect("get_explicit_count_fast must succeed before benchmarking");
    let baseline_list = omg_lib::package_managers::alpm_direct::list_explicit_fast()
        .expect("list_explicit_fast must succeed before benchmarking");
    assert_eq!(
        baseline_explicit,
        baseline_list.len(),
        "explicit count must match list_explicit_fast length"
    );
    assert!(
        baseline_counts.0 >= baseline_explicit,
        "total package count must be at least explicit count"
    );

    // Benchmark get_counts (all counts in single pass)
    group.bench_function("get_counts_single_pass", |b| {
        b.iter(|| {
            let counts = omg_lib::package_managers::alpm_direct::get_counts()
                .expect("get_counts failed during benchmark");
            black_box(counts);
        });
    });

    // Benchmark get_explicit_count_fast (count only, no list)
    group.bench_function("get_explicit_count_fast", |b| {
        b.iter(|| {
            let count = omg_lib::package_managers::alpm_direct::get_explicit_count_fast()
                .expect("get_explicit_count_fast failed during benchmark");
            black_box(count);
        });
    });

    // Compare with full list generation
    group.bench_function("list_explicit_then_count", |b| {
        b.iter(|| {
            let list = omg_lib::package_managers::alpm_direct::list_explicit_fast()
                .expect("list_explicit_fast failed during benchmark");
            black_box(list.len());
        });
    });

    group.finish();
}

#[cfg(not(feature = "arch"))]
fn bench_count_operations(_c: &mut Criterion) {
    eprintln!("Skipping count benchmarks - arch feature not enabled");
}

criterion_group!(benches, bench_count_operations);
criterion_main!(benches);
