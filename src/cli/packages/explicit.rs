//! Explicit package listing functionality

#[cfg(unix)]
use crate::core::client::SyncDaemonClient;
#[cfg(unix)]
use crate::daemon::protocol::{Request, ResponseResult};
use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Serialize)]
struct ExplicitJson {
    packages: Vec<String>,
    count: usize,
}

pub fn explicit_sync(count: bool) -> Result<()> {
    explicit_sync_with_json(count, false)
}

/// Print a package count as JSON or plain text.
fn print_count(count: usize, json: bool) -> Result<()> {
    if json {
        let value = serde_json::json!({ "count": count });
        let json_str = serde_json::to_string_pretty(&value)
            .context("Failed to serialize explicit package count as JSON")?;
        println!("{json_str}");
    } else {
        println!("{count}");
    }
    Ok(())
}

fn render_explicit_packages(packages: Vec<String>, count: bool, json: bool) -> Result<()> {
    if count {
        print_count(packages.len(), json)
    } else {
        display_explicit_list(packages, json)
    }
}

#[cfg(unix)]
fn handle_daemon_explicit_reply(
    reply: Result<ResponseResult>,
    count: bool,
    json: bool,
) -> Option<Result<()>> {
    match reply {
        Ok(ResponseResult::ExplicitCount(c)) if count => Some(print_count(c, json)),
        Ok(ResponseResult::Explicit(res)) if !count => {
            Some(display_explicit_list(res.packages, json))
        }
        Ok(_) => {
            tracing::debug!("Unexpected daemon reply to explicit package query");
            None
        }
        Err(error) => {
            tracing::debug!("Daemon explicit-list call failed: {error}");
            None
        }
    }
}

#[cfg(feature = "arch")]
fn resolve_arch_explicit_count(
    cached: Option<usize>,
    fallback: impl FnOnce() -> Result<usize>,
) -> Result<usize> {
    match cached {
        Some(count) => Ok(count),
        None => fallback(),
    }
}

pub fn explicit_sync_with_json(count: bool, json: bool) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    if backend == crate::package_managers::Backend::Mock {
        // Test mode must observe the isolated mock state before consulting a
        // real daemon, fast-status file, or host package database.
        let packages = crate::package_managers::list_explicit_fast()
            .context("Failed to list explicitly installed test packages")?;
        return render_explicit_packages(packages, count, json);
    }

    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        // The Fedora daemon runs the same live DNF query for every request.
        let packages = crate::cli::tea::run_blocking_future(
            crate::package_managers::dnf::DnfPackageManager::read_user_installed_names(),
        )?
        .context("Failed to list explicitly installed Fedora packages")?;
        return if count {
            print_count(packages.len(), json)
        } else {
            display_explicit_list(packages.into_iter().collect(), json)
        };
    }

    #[cfg(unix)]
    if let Ok(mut client) = if count {
        SyncDaemonClient::acquire_with_timeout(crate::core::client::PROMPT_COUNTER_TIMEOUT)
    } else {
        SyncDaemonClient::acquire()
    } {
        let request = if count {
            Request::ExplicitCount { id: 0 }
        } else {
            Request::Explicit { id: 0 }
        };

        if let Some(result) = handle_daemon_explicit_reply(client.call(&request), count, json) {
            return result;
        }
    } else {
        tracing::debug!("Daemon unavailable for explicit listing; using direct backend");
    }

    #[cfg(any(feature = "arch", feature = "debian"))]
    if count {
        #[cfg(feature = "debian")]
        if backend == crate::package_managers::Backend::Debian {
            let (_, explicit, _, _) = crate::package_managers::debian_db::get_counts_fast()
                .context("Failed to count explicitly installed packages")?;
            return print_count(explicit, json);
        }
        #[cfg(feature = "arch")]
        if backend == crate::package_managers::Backend::Arch {
            let explicit = resolve_arch_explicit_count(
                crate::core::fast_status::FastStatus::read_explicit_count(),
                crate::package_managers::pacman_db::get_explicit_count,
            )?;
            return print_count(explicit, json);
        }
    }
    let packages = crate::package_managers::list_explicit_fast()
        .context("Failed to list explicitly installed packages")?;
    render_explicit_packages(packages, count, json)
}

impl ExplicitJson {
    fn new(mut packages: Vec<String>) -> Self {
        packages.sort();
        Self {
            count: packages.len(),
            packages,
        }
    }
}

fn display_explicit_list(packages: Vec<String>, json: bool) -> Result<()> {
    let output = ExplicitJson::new(packages);

    if json {
        let json_str = serde_json::to_string_pretty(&output)
            .context("Failed to serialize explicit package list as JSON")?;
        println!("{json_str}");
        return Ok(());
    }

    use owo_colors::OwoColorize;
    use std::io::Write;
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    crate::cli::modern_ui::print_phase_header(
        "📦",
        "Explicit Packages",
        &format!("{} installed", output.count),
    );
    println!();

    for pkg in &output.packages {
        let pkg = crate::cli::style::sanitize_terminal_text(pkg);
        if crate::cli::style::colors_enabled() {
            writeln!(stdout, "  {} {}", "·".cyan(), pkg.bold())?;
        } else {
            writeln!(stdout, "  · {pkg}")?;
        }
    }

    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_json_keeps_count_and_sorted_names_together() {
        let output = ExplicitJson::new(vec!["zsh".into(), "bash".into()]);
        assert_eq!(
            serde_json::to_value(output).unwrap(),
            serde_json::json!({"packages": ["bash", "zsh"], "count": 2})
        );
        assert_eq!(
            serde_json::to_value(ExplicitJson::new(Vec::new())).unwrap(),
            serde_json::json!({"packages": [], "count": 0})
        );
    }

    #[cfg(all(unix, feature = "arch"))]
    #[test]
    #[serial_test::serial]
    fn explicit_arch_falls_back_on_daemon_eof_and_reads_local_db() {
        struct RestoreAlpm;
        impl Drop for RestoreAlpm {
            fn drop(&mut self) {
                crate::core::paths::reset_test_overrides();
                crate::package_managers::alpm_direct::clear_alpm_cache();
            }
        }

        let dir = tempfile::tempdir().expect("alpm fixture");
        let root = dir.path().join("root");
        let db = dir.path().join("db");
        let local = db.join("local");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(local.join("demo-1.0-1")).expect("create local db");
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").expect("db version");
        std::fs::write(
            local.join("demo-1.0-1/desc"),
            "%NAME%\ndemo\n\n%VERSION%\n1.0-1\n\n%REASON%\n0\n\n",
        )
        .expect("write local desc");

        let _restore = RestoreAlpm;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root.clone()), Some(db));

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_TEST_DISTRO", None),
                ("OMG_DISABLE_DAEMON", Some("1")),
            ],
            || {
                explicit_sync_with_json(true, true).expect("direct arch count fallback");
                explicit_sync_with_json(false, true).expect("direct arch list fallback");
                explicit_sync_with_json(true, false).expect("direct arch plain count");
            },
        );

        let blocking_file = dir.path().join("not-a-db-dir");
        std::fs::write(&blocking_file, b"x").expect("blocking file");
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(blocking_file));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_TEST_DISTRO", None),
                ("OMG_DISABLE_DAEMON", Some("1")),
            ],
            || {
                assert!(explicit_sync_with_json(true, true).is_err());
            },
        );

        assert_eq!(
            resolve_arch_explicit_count(Some(7), || Ok(0)).expect("cached count"),
            7
        );
        assert_eq!(
            resolve_arch_explicit_count(None, || Ok(4)).expect("fallback count"),
            4
        );
        assert!(
            handle_daemon_explicit_reply(Ok(ResponseResult::ExplicitCount(3)), true, true)
                .expect("count reply")
                .is_ok()
        );
        assert!(
            handle_daemon_explicit_reply(
                Ok(ResponseResult::Explicit(
                    crate::daemon::protocol::ExplicitResult {
                        packages: vec!["bash".into()],
                    }
                )),
                false,
                true,
            )
            .expect("list reply")
            .is_ok()
        );
        assert!(
            handle_daemon_explicit_reply(Ok(ResponseResult::Ping("pong".into())), false, false,)
                .is_none()
        );
        assert!(handle_daemon_explicit_reply(Err(anyhow::anyhow!("eof")), false, false).is_none());
        render_explicit_packages(vec!["bash".into()], true, true).expect("render count");
        render_explicit_packages(vec!["bash".into()], false, true).expect("render list");
    }

    #[cfg(all(
        target_os = "linux",
        not(any(
            feature = "arch",
            feature = "debian",
            feature = "debian-pure",
            feature = "fedora",
            feature = "macos"
        ))
    ))]
    #[test]
    fn public_explicit_listing_without_backend_fails_in_every_mode() {
        use crate::core::env::distro::Distro;
        const NAME: &str = "cli::packages::explicit::tests::public_explicit_listing_without_backend_fails_in_every_mode";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                let expected = match crate::core::env::distro::detect_distro() {
                    Distro::Arch => {
                        "This omg binary lacks the arch package backend required by Arch. Install the matching distro build, or rebuild with --no-default-features --features arch,pgp,license"
                    }
                    Distro::Debian => {
                        "This omg binary lacks the debian package backend required by Debian. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
                    }
                    Distro::Ubuntu => {
                        "This omg binary lacks the debian package backend required by Ubuntu. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
                    }
                    Distro::Fedora => {
                        "This omg binary lacks the fedora package backend required by Fedora. Install the matching distro build, or rebuild with --no-default-features --features fedora,pgp,license"
                    }
                    Distro::Unknown => {
                        "Unsupported Linux distribution: no live package backend can be selected"
                    }
                    Distro::MacOS => panic!("Linux fixture must not select Homebrew"),
                };
                for count in [false, true] {
                    for json in [false, true] {
                        let error = explicit_sync_with_json(count, json)
                            .expect_err("listing without a backend must fail");
                        assert_eq!(error.to_string(), expected, "count={count}, json={json}");
                    }
                }
            },
        );
    }
}
