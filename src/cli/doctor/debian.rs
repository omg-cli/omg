use crate::cli::style;

/// Check content from one bounded, read-only snapshot per native input.
pub(super) fn check_debian_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    {
        check_debian_infra_at(
            std::path::Path::new("/var/lib/dpkg/status"),
            std::path::Path::new("/var/lib/apt/lists"),
        )
    }
    #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
    {
        println!(
            "  {} Debian index validation is unavailable in this binary",
            style::error("✗")
        );
        1
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub(super) fn check_debian_infra_at(status: &std::path::Path, lists: &std::path::Path) -> usize {
    let mut issues = 0;
    for (label, path, result) in [
        (
            "dpkg package database",
            status,
            crate::package_managers::debian_db::db::validate_native_status(status),
        ),
        (
            "APT package indexes",
            lists,
            crate::package_managers::debian_db::db::validate_native_packages(lists),
        ),
    ] {
        match result {
            Ok(()) => println!("  {}", style::success(&debian_health_label(label, path))),
            Err(error) => {
                println!("  {} {label}: {error:#}", style::error("✗"));
                issues += 1;
            }
        }
    }
    issues
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub(super) fn debian_health_label(label: &str, path: &std::path::Path) -> String {
    format!("{label} ({})", path.display())
}
