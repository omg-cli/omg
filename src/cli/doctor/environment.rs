use crate::cli::style;
#[cfg(unix)]
use crate::core::client::DaemonClient;

pub(super) fn check_optional_command(cmd: &str, purpose: &str, warnings: &mut usize) {
    let available = if crate::core::paths::test_mode() {
        true
    } else {
        which::which(cmd).is_ok()
    };
    if available {
        println!(
            "  {}",
            style::success(&format!("Optional tool available: {cmd}"))
        );
    } else {
        println!(
            "  {}",
            style::warning(&format!("Optional tool unavailable: {cmd} ({purpose})"))
        );
        *warnings += 1;
    }
}

pub(super) fn check_required_system_command(cmd: &str, issues: &mut usize) {
    if crate::core::paths::test_mode() {
        println!("  {}", style::success(&format!("Found dependency: {cmd}")));
        return;
    }
    if crate::core::privilege::root_controlled_program_path(cmd).is_ok() {
        println!("  {}", style::success(&format!("Found dependency: {cmd}")));
    } else {
        println!("  {}", style::error(&format!("Missing dependency: {cmd}")));
        *issues += 1;
    }
}

/// Daemon reachability. `Down` means no socket at all; `SocketStale`
/// means a socket file exists but no daemon answers behind it. Both warn
/// without failing the run: the daemon only accelerates reads.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DaemonStatus {
    Running,
    Down,
    SocketStale,
}

pub(super) async fn check_daemon() -> DaemonStatus {
    if crate::core::paths::test_mode() {
        return DaemonStatus::Running;
    }

    #[cfg(not(unix))]
    {
        // Daemon not supported on Windows
        return DaemonStatus::Down;
    }

    #[cfg(unix)]
    match DaemonClient::connect().await {
        Ok(_) => DaemonStatus::Running,
        Err(e) => {
            // Provide diagnostic feedback
            let socket_path = crate::core::paths::socket_path();
            if socket_path.exists() {
                // Check if it's a permission issue (common under sudo)
                if let Ok(meta) = std::fs::metadata(&socket_path) {
                    use std::os::unix::fs::MetadataExt;
                    let socket_uid = meta.uid();
                    let current_uid = rustix::process::getuid().as_raw();

                    if socket_uid != current_uid {
                        println!(
                            "    {} Socket exists at {}, but belongs to UID {} (you are UID {})",
                            style::error("✗"),
                            socket_path.display(),
                            socket_uid,
                            current_uid
                        );
                        println!(
                            "      Hint: The daemon was likely started by a different user. Try restarting it."
                        );
                        return DaemonStatus::SocketStale;
                    }
                }

                println!(
                    "    {} Socket exists at {}, but connection failed: {:#}",
                    style::warning("⚠"),
                    socket_path.display(),
                    e
                );
                DaemonStatus::SocketStale
            } else {
                // Check if we can find it in common locations despite environment
                let uid = rustix::process::getuid().as_raw();
                let common_path = std::path::PathBuf::from(format!("/run/user/{uid}/omg.sock"));
                if common_path.exists() {
                    println!(
                        "    {} Daemon socket found at {} but client failed to connect!",
                        style::warning("⚠"),
                        common_path.display()
                    );
                    println!("      Hint: Check if the daemon process is actually alive.");
                    DaemonStatus::SocketStale
                } else {
                    DaemonStatus::Down
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PathStatus {
    Current,
    Missing,
    Shadowed(std::path::PathBuf),
    Unverifiable,
}

pub(super) fn check_path() -> PathStatus {
    if crate::core::paths::test_mode() {
        return PathStatus::Current;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return PathStatus::Missing;
    };
    let (Ok(cwd), Ok(current_exe)) = (std::env::current_dir(), std::env::current_exe()) else {
        return PathStatus::Unverifiable;
    };
    path_status(&path_var, &cwd, &current_exe)
}

pub(super) fn path_status(
    path_var: &std::ffi::OsStr,
    cwd: &std::path::Path,
    current_exe: &std::path::Path,
) -> PathStatus {
    // Shell lookup uses the first runnable match, including relative PATH
    // entries. Resolve each entry against the caller's cwd before probing so
    // this stays testable without changing the process-wide working directory.
    for entry in std::env::split_paths(path_var) {
        let directory = if entry.is_absolute() {
            entry
        } else {
            cwd.join(entry)
        };
        let Ok(mut matches) = which::which_in_global("omg", Some(directory.as_os_str())) else {
            continue;
        };
        let Some(found) = matches.next() else {
            continue;
        };
        // `which` decides executability from mode bits alone, so a directory
        // carrying any execute bit can be returned as a match. A directory is
        // not a runnable `omg`; keep searching the remaining PATH entries.
        if !found.is_file() {
            continue;
        }
        return match same_executable_file(&found, current_exe) {
            Some(true) => PathStatus::Current,
            Some(false) => PathStatus::Shadowed(found),
            None => PathStatus::Unverifiable,
        };
    }
    PathStatus::Missing
}

#[cfg(unix)]
fn same_executable_file(found: &std::path::Path, running: &std::path::Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;

    let found = found.metadata().ok()?;
    let running = running.metadata().ok()?;
    Some(found.dev() == running.dev() && found.ino() == running.ino())
}

#[cfg(not(unix))]
fn same_executable_file(found: &std::path::Path, running: &std::path::Path) -> Option<bool> {
    Some(found.canonicalize().ok()? == running.canonicalize().ok()?)
}

pub(super) fn check_shell_hook() -> bool {
    if crate::core::paths::test_mode() {
        return true;
    }
    // A doctor subshell cannot inspect live shell functions, so verify the
    // hook the same way `omg init` installs it: $SHELL's rc file contains the
    // hook line. The previous stub was hard-wired to `true`, which made doctor
    // report "Shell hook active" unconditionally — false confidence in a
    // diagnostics tool.
    crate::cli::init::shell_from_env().is_some_and(crate::cli::init::shell_rc_has_hook)
}
