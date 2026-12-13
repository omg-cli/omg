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

#[allow(
    clippy::needless_return,
    reason = "additive backend feature branches return before compiled fallbacks"
)]
pub fn explicit_sync_with_json(count: bool, json: bool) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    if crate::core::paths::test_mode() {
        // Test mode must observe the isolated mock state before consulting a
        // real daemon, fast-status file, or host package database.
        let packages = crate::package_managers::list_explicit_fast()
            .context("Failed to list explicitly installed test packages")?;
        if count {
            print_count(packages.len(), json)?;
        } else {
            display_explicit_list(packages, json)?;
        }
        return Ok(());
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

        match client.call(&request) {
            Ok(res) => match res {
                ResponseResult::ExplicitCount(c) if count => {
                    print_count(c, json)?;
                    return Ok(());
                }
                ResponseResult::Explicit(res) if !count => {
                    display_explicit_list(res.packages, json)?;
                    return Ok(());
                }
                // The daemon answered but not for this request; fall through
                // to the direct backends instead of failing. Enumerated rather
                // than `_` so a newly added response variant forces this
                // decision point to be revisited.
                ResponseResult::ExplicitCount(_)
                | ResponseResult::Explicit(_)
                | ResponseResult::Search(_)
                | ResponseResult::Info(_)
                | ResponseResult::Status(_)
                | ResponseResult::SecurityAudit(_)
                | ResponseResult::Ping(_)
                | ResponseResult::CacheStats { .. }
                | ResponseResult::IndexRefreshed { .. }
                | ResponseResult::Metrics(_)
                | ResponseResult::Suggest(_)
                | ResponseResult::Message(_)
                | ResponseResult::DebianSearch(_)
                | ResponseResult::Health(_)
                | ResponseResult::ListUpdates(_)
                | ResponseResult::StatusMetadata(_) => {}
            },
            Err(error) => {
                tracing::debug!("Daemon explicit-list call failed: {error}");
            }
        }
    } else {
        tracing::debug!("Daemon unavailable for explicit listing; using direct backend");
    }

    if backend == crate::package_managers::Backend::MacOS {
        let packages = crate::package_managers::list_explicit_fast()
            .context("Failed to list explicitly installed Homebrew packages")?;
        return if count {
            print_count(packages.len(), json)
        } else {
            display_explicit_list(packages, json)
        };
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        if count {
            let (_, explicit, _, _) = crate::package_managers::debian_db::get_counts_fast()
                .context("Failed to count explicitly installed packages")?;
            print_count(explicit, json)?;
        } else {
            let packages = crate::package_managers::debian_db::list_explicit_fast()
                .context("Failed to list explicitly installed packages")?;
            display_explicit_list(packages, json)?;
        }
        return Ok(());
    }

    if count {
        if let Some(c) = crate::core::fast_status::FastStatus::read_explicit_count() {
            print_count(c, json)?;
            return Ok(());
        }

        #[cfg(feature = "arch")]
        {
            let count = crate::package_managers::pacman_db::get_explicit_count()?;
            print_count(count, json)?;
            return Ok(());
        }

        #[cfg(all(
            any(feature = "debian", feature = "debian-pure"),
            not(feature = "arch")
        ))]
        {
            let packages = crate::package_managers::list_explicit_fast()
                .context("Failed to list explicitly installed packages")?;
            print_count(packages.len(), json)?;
            return Ok(());
        }

        #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
        {
            return explicit_requires_backend();
        }
    }

    #[cfg(feature = "arch")]
    {
        let packages = crate::package_managers::list_explicit_fast()
            .context("Failed to list explicitly installed packages")?;
        display_explicit_list(packages, json)?;
        #[allow(
            clippy::needless_return,
            reason = "required when additive backend features compile later fallback blocks"
        )]
        return Ok(());
    }

    #[cfg(all(
        any(feature = "debian", feature = "debian-pure"),
        not(feature = "arch")
    ))]
    {
        let packages = crate::package_managers::list_explicit_fast()
            .context("Failed to list explicitly installed packages")?;
        display_explicit_list(packages, json)?;
        return Ok(());
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    explicit_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
fn explicit_requires_backend() -> Result<()> {
    anyhow::bail!(
        "Explicit package listing is not available without an Arch or Debian package backend"
    )
}

fn display_explicit_list(mut packages: Vec<String>, json: bool) -> Result<()> {
    packages.sort();

    if json {
        let output = ExplicitJson {
            count: packages.len(),
            packages,
        };
        let json_str = serde_json::to_string_pretty(&output)
            .context("Failed to serialize explicit package list as JSON")?;
        println!("{json_str}");
        return Ok(());
    }

    use owo_colors::OwoColorize;
    use std::io::Write;
    let mut stdout = std::io::BufWriter::new(std::io::stdout());

    // Modern header (written directly; the buffered writer only carries the
    // package lines below and is flushed before the function returns).
    crate::cli::modern_ui::print_phase_header(
        "📦",
        "Explicit Packages",
        &format!("{} installed", packages.len()),
    );
    println!();

    for pkg in &packages {
        if crate::cli::style::colors_enabled() {
            writeln!(stdout, "  {} {}", "·".cyan(), pkg.bold())?;
        } else {
            writeln!(stdout, "  · {pkg}")?;
        }
    }

    println!();
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_without_backend_is_an_error() {
        let error = explicit_requires_backend()
            .expect_err("explicit listing with no backend must not look like success");
        assert!(
            error
                .to_string()
                .contains("not available without an Arch or Debian package backend"),
            "got: {error}"
        );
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
