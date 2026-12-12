#[cfg(feature = "arch")]
use anyhow::Result;

#[cfg(feature = "arch")]
use crate::cli::style;

/// Check the Arch Linux infrastructure the ALPM backend depends on:
/// the pacman configuration file (`/etc/pacman.conf`) and the ALPM local
/// package database directory (`/var/lib/pacman/local`).
#[cfg(feature = "arch")]
pub(super) async fn check_arch_infra() -> usize {
    if crate::core::paths::test_mode() {
        return 0;
    }

    let mut issues = 0;

    let conf_path = crate::core::paths::pacman_conf_path();
    let mut db_path: Option<String> = None;
    if conf_path.exists() {
        match crate::core::pacman_conf::PacmanConfig::parse(&conf_path) {
            Ok(config) => {
                println!(
                    "  {} pacman configuration ({}, {} repos configured)",
                    style::success("✓"),
                    conf_path.display(),
                    config.repos.len()
                );
                db_path = config.db_path;
            }
            Err(e) => {
                println!(
                    "  {} invalid pacman configuration ({}): {e}",
                    style::error("✗"),
                    conf_path.display()
                );
                issues += 1;
            }
        }
    } else {
        println!(
            "  {} pacman configuration missing ({})",
            style::error("✗"),
            conf_path.display()
        );
        issues += 1;
    }

    let local_dir = match crate::core::paths::pacman_local_dir_result() {
        Ok(path) => path,
        Err(error) => {
            println!(
                "  {} ALPM local package database path unavailable: {error}",
                style::error("✗")
            );
            return issues + 1 + check_pacman_lock(db_path.as_deref());
        }
    };
    if local_dir.is_dir() {
        let health =
            crate::package_managers::pacman_db::check_native_local_db_health(&local_dir).await;
        issues += alpm_health_issue_count(&health);
        match health {
            Ok(observed) => {
                let packages = observed.packages;
                if let Err(error) = &observed.native {
                    println!(
                        "  {} ALPM native database check failed ({}): {error}",
                        style::error("✗"),
                        local_dir.display()
                    );
                    for entry in &observed.missing {
                        println!(
                            "  {} ALPM dependency unsatisfied: {} requires {}",
                            style::error("✗"),
                            entry.package,
                            entry.dependency
                        );
                    }
                }
                if observed.native.is_ok() {
                    println!(
                        "  {} ALPM local package database ({}, {packages} packages verified), dependencies/conflicts/ownership verified",
                        style::success("✓"),
                        local_dir.display()
                    );
                } else if !observed.missing.is_empty() {
                    println!(
                        "  {} ALPM local package database inconsistent: {} of {packages} dependencies unmet ({})",
                        style::error("✗"),
                        observed.missing.len(),
                        local_dir.display()
                    );
                }
            }
            Err(error) => println!(
                "  {} ALPM local package database inconsistent ({}): {error}",
                style::error("✗"),
                local_dir.display()
            ),
        }
    } else {
        println!(
            "  {} ALPM local package database missing ({})",
            style::error("✗"),
            local_dir.display()
        );
        issues += 1;
    }

    issues += check_pacman_lock(db_path.as_deref());

    issues
}

#[cfg(feature = "arch")]
pub(super) fn alpm_health_issue_count(
    health: &Result<crate::package_managers::pacman_db::NativeLocalDbHealth>,
) -> usize {
    // Parser errors stay fatal. Pacman's -Dk is the graph health authority.
    usize::from(!matches!(health, Ok(observed) if observed.native.is_ok()))
}

#[cfg(not(feature = "arch"))]
pub(super) fn check_arch_infra() -> std::future::Ready<usize> {
    std::future::ready(0)
}

/// Process names recognized by the ALPM lock diagnostic.
#[cfg(feature = "arch")]
const DB_LOCK_HOLDERS: &[&str] = &["pacman", "yay", "paru", "pikaur", "omg"];

/// Whether any package-manager process is currently running, by binary
/// name. Shared by the lock check and its test so both agree on liveness.
///
/// The calling process is excluded by PID: without this, `omg doctor`
/// (comm `omg`) always matches itself and a stale lock is misreported as
/// held by a running manager.
#[cfg(feature = "arch")]
pub(super) fn package_manager_running() -> std::io::Result<bool> {
    any_manager_running(std::path::Path::new("/proc"), std::process::id())
}

/// Testable core of [`package_manager_running`]: scan `proc_root` for
/// [`DB_LOCK_HOLDERS`] entries other than `self_pid`.
#[cfg(feature = "arch")]
pub(super) fn any_manager_running(
    proc_root: &std::path::Path,
    self_pid: u32,
) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        match std::fs::read_to_string(entry.path().join("comm")) {
            Ok(comm) if DB_LOCK_HOLDERS.contains(&comm.trim()) => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Report the lock and any visible package-manager activity.
#[cfg(feature = "arch")]
pub(super) fn check_pacman_lock(db_path: Option<&str>) -> usize {
    check_pacman_lock_with(db_path, package_manager_running)
}

#[cfg(feature = "arch")]
pub(super) fn check_pacman_lock_with(
    db_path: Option<&str>,
    manager_running: impl FnOnce() -> std::io::Result<bool>,
) -> usize {
    let lock = std::path::Path::new(db_path.unwrap_or("/var/lib/pacman")).join("db.lck");
    let (issue, icon, detail) = match std::fs::symlink_metadata(&lock) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => (
            true,
            style::error("✗"),
            format!("Cannot inspect database lock: {error}"),
        ),
        Ok(_) => match manager_running() {
            Ok(true) => (
                false,
                style::info("ℹ"),
                "Database lock present while a package manager is running".to_owned(),
            ),
            Ok(false) => (
                true,
                style::error("✗"),
                "Database lock owner could not be verified. No recognized package manager was visible.".to_owned(),
            ),
            Err(error) => (
                true,
                style::error("✗"),
                format!("Database lock owner could not be verified. Process scan unavailable: {error}"),
            ),
        },
    };
    println!("  {icon} {detail} ({})", lock.display());
    usize::from(issue)
}
