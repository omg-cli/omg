//! Remove functionality for packages

#[cfg(any(feature = "fedora", feature = "debian"))]
use anyhow::Context as _;
use anyhow::Result;

use super::dispatch_backend;

#[cfg(feature = "arch")]
mod arch;
mod generic;

fn reject_control_or_whitespace_targets(packages: &[String]) -> Result<()> {
    if let Some(pkg) = packages.iter().find(|pkg| {
        pkg.is_empty()
            || pkg
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    }) {
        anyhow::bail!(
            "Invalid package name '{}'",
            crate::cli::style::sanitize_terminal_text(pkg)
        );
    }
    Ok(())
}

fn validate_removal_targets(
    packages: &[String],
    backend: Option<crate::package_managers::Backend>,
) -> Result<()> {
    #[cfg(not(feature = "debian"))]
    let _ = backend;
    #[cfg(feature = "debian")]
    if backend == Some(crate::package_managers::Backend::Debian) {
        return crate::package_managers::apt::validate_removal_selectors(packages)
            .context("Invalid package name");
    }
    for pkg in packages {
        if let Err(e) = crate::core::security::validate_package_name(pkg) {
            anyhow::bail!("Invalid package name '{pkg}': {e}");
        }
    }
    Ok(())
}

/// Remove packages.
///
/// # Arguments
/// * `packages` - Package names to remove (each is validated)
/// * `recursive` - Also remove unneeded dependencies on backends that support it
/// * `yes` - Skip the package-removal confirmation
/// * `dry_run` - Preview what would be removed without touching the system
pub async fn remove(packages: &[String], recursive: bool, yes: bool, dry_run: bool) -> Result<()> {
    if packages.is_empty() {
        anyhow::bail!("No packages specified");
    }
    let targets = super::deduplicate_packages(packages);
    let packages = targets.as_slice();
    reject_control_or_whitespace_targets(packages)?;
    let backend = crate::package_managers::resolve_backend()?;

    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        crate::package_managers::DnfPackageManager::validate_package_selectors(packages)
            .context("Invalid package name")?;
        validate_removal_mode(recursive)?;
        return remove_fedora(packages, yes, dry_run).await;
    }

    validate_removal_targets(packages, Some(backend))?;
    validate_removal_mode(recursive)?;

    #[cfg(feature = "debian")]
    if backend == crate::package_managers::Backend::Debian && !dry_run {
        return remove_debian(packages, yes).await;
    }

    if dry_run {
        return remove_dry_run(
            packages,
            #[cfg(feature = "arch")]
            recursive,
        )
        .await;
    }

    let removal_count = removal_confirmation_count(packages).await?;
    if !super::common::confirm_package_mutation("removal", removal_count, yes).await? {
        crate::cli::modern_ui::print_warning("Removal cancelled");
        return Ok(());
    }

    remove_packages(packages, recursive).await
}

#[cfg(feature = "debian")]
async fn remove_debian(packages: &[String], yes: bool) -> Result<()> {
    use crate::package_managers::{AptPackageManager, PackageManager as _};

    if !crate::core::is_root() {
        // Run the preview and approval in the process that will apply the APT plan.
        let mut args = vec!["remove"];
        if yes {
            args.push("--yes");
        }
        args.push("--");
        args.extend(packages.iter().map(String::as_str));
        return crate::core::privilege::run_privileged_child(&args).await;
    }

    let plan = AptPackageManager::new().removal_plan(packages).await?;
    if plan.is_empty() {
        crate::cli::modern_ui::print_info("APT reported no packages to remove");
        return Ok(());
    }
    generic::report_preview(&plan, true, false);
    if !super::common::confirm_package_mutation("removal", plan.len(), yes).await? {
        crate::cli::modern_ui::print_warning("Removal cancelled");
        return Ok(());
    }
    use crate::core::history::{HistoryManager, PackageChange, TransactionType};

    let history = HistoryManager::new()?;
    let changes = plan
        .iter()
        .map(|package| {
            let (name, architecture) = package
                .name
                .split_once(':')
                .map_or((package.name.as_str(), None), |(name, arch)| {
                    (name, Some(arch.to_owned()))
                });
            PackageChange {
                architecture,
                name: name.to_owned(),
                old_version: Some(package.version.clone()),
                new_version: None,
                source: "apt".to_owned(),
            }
        })
        .collect();
    super::common::report_removal(packages, async {
        let outcome = AptPackageManager::replay_removal(packages, &plan).await;
        history.finish_operation(TransactionType::Remove, changes, outcome)
    })
    .await
}

#[cfg(feature = "fedora")]
async fn remove_fedora(packages: &[String], yes: bool, dry_run: bool) -> Result<()> {
    use crate::package_managers::DnfPackageManager;

    if dry_run {
        let preview = DnfPackageManager::preview_removal(packages).await?;
        crate::cli::modern_ui::print_phase_header("🗑️", "Remove Preview", "dry run");
        super::common::print_dnf_preview(&preview);
        crate::cli::ui::print_dry_run_footer();
        return Ok(());
    }
    if !crate::core::is_root() {
        return DnfPackageManager::remove_with_elevation(packages, yes).await;
    }
    let Some(plan) = review_fedora_removal(packages, yes).await? else {
        return Ok(());
    };
    let history = crate::core::history::HistoryManager::new()?;
    let manager = DnfPackageManager::new();
    super::common::report_removal(packages, manager.replay_removal(plan, &history)).await
}

#[cfg(feature = "fedora")]
pub(crate) async fn review_fedora_removal(
    packages: &[String],
    yes: bool,
) -> Result<Option<crate::package_managers::dnf::PreparedDnfRemoval>> {
    use crate::package_managers::DnfPackageManager;

    let Some(plan) = DnfPackageManager::prepare_removal(packages)
        .await?
        .filter(|plan| !plan.packages().is_empty())
    else {
        crate::cli::modern_ui::print_info("DNF reported no packages to remove");
        return Ok(None);
    };
    generic::report_preview(plan.packages(), true, false);
    if !super::common::confirm_package_mutation("removal", plan.packages().len(), yes).await? {
        crate::cli::modern_ui::print_warning("Removal cancelled");
        return Ok(None);
    }
    crate::core::security::SecurityPolicy::load_default()?;
    Ok(Some(plan))
}

async fn removal_confirmation_count(packages: &[String]) -> Result<usize> {
    dispatch_backend! {
        debian: { unreachable!("Debian removals return early via remove_debian or remove_dry_run") },
        arch: { Ok(packages.len()) },
        generic: { generic::confirmation_count(packages).await },
    }
}

fn validate_removal_mode(recursive: bool) -> Result<()> {
    #[cfg(feature = "arch")]
    if super::mock_arch_backend()? {
        return Ok(());
    }
    dispatch_backend! {
        debian: {
            anyhow::ensure!(!recursive, "Recursive removal is not supported by the Debian backend");
            Ok(())
        },
        arch: { let _ = recursive; Ok(()) },
        generic: {
            anyhow::ensure!(!recursive, "Recursive removal is not supported by this package backend");
            Ok(())
        },
    }
}

async fn remove_packages(packages: &[String], recursive: bool) -> Result<()> {
    dispatch_backend! {
        debian: {
            let _ = recursive;
            unreachable!("Debian removals return early via remove_debian or remove_dry_run")
        },
        arch: {
            let manager = std::sync::Arc::new(
                crate::package_managers::ArchPackageManager::with_recursive_removal(recursive),
            );
            super::common::remove_with_manager(packages, manager).await
        },
        generic: {
            let _ = recursive;
            super::common::remove_via_service(packages).await
        },
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "backend feature dispatch may select fallible implementations"
)]
#[cfg_attr(
    feature = "arch",
    allow(
        clippy::unused_async,
        reason = "the Arch backend previews synchronously"
    )
)]
async fn remove_dry_run(
    packages: &[String],
    #[cfg(feature = "arch")] recursive: bool,
) -> Result<()> {
    #[cfg(feature = "arch")]
    if super::mock_arch_backend()? {
        return arch::remove_dry_run(packages, recursive);
    }
    dispatch_backend! {
        debian: { generic::remove_dry_run(packages).await },
        arch: { arch::remove_dry_run(packages, recursive) },
        generic: { generic::remove_dry_run(packages).await },
    }
}

#[cfg(test)]
mod tests {
    use super::remove;
    #[cfg(any(not(feature = "arch"), debug_assertions))]
    use super::validate_removal_mode;

    #[cfg(feature = "debian")]
    #[test]
    fn only_debian_removes_architecture_qualified_targets_without_pins() {
        use crate::package_managers::Backend;

        let targets = ["libfoo:amd64".to_owned()];
        assert!(super::validate_removal_targets(&targets, Some(Backend::Debian)).is_ok());
        for backend in [
            Backend::Arch,
            Backend::Fedora,
            Backend::MacOS,
            Backend::Mock,
        ] {
            assert!(super::validate_removal_targets(&targets, Some(backend)).is_err());
        }
        for invalid in [
            "libfoo:amd64=1",
            "libfoo=1",
            "libfoo:",
            "libfoo:amd64:arm64",
        ] {
            let result = super::validate_removal_targets(&[invalid.into()], Some(Backend::Debian));
            assert!(result.is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn removal_targets_are_validated_before_backend_dispatch() {
        for recursive in [false, true] {
            let error = remove(&["invalid\nname".to_string()], recursive, true, true)
                .await
                .expect_err("invalid removal target must fail before backend selection");
            assert!(error.to_string().contains("Invalid package name"));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[serial_test::serial]
    fn repeated_removal_target_records_one_change() -> anyhow::Result<()> {
        let fixture = tempfile::tempdir()?;
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_DISTRO", Some(std::ffi::OsStr::new("arch"))),
                ("OMG_DATA_DIR", Some(fixture.path().as_os_str())),
                ("OMG_CONFIG_DIR", Some(fixture.path().as_os_str())),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        assert_eq!(
                            crate::package_managers::resolve_backend()?,
                            crate::package_managers::Backend::Mock
                        );
                        let manager = crate::package_managers::get_package_manager()?;
                        manager.install(&["git".to_owned()]).await?;
                        remove(&["git".to_owned(), "git".to_owned()], false, true, false).await?;
                        assert!(!manager.is_installed("git").await?);
                        let history = crate::core::history::HistoryManager::load_existing()?;
                        assert_eq!(history.len(), 1);
                        assert_eq!(history[0].changes.len(), 1);
                        assert_eq!(history[0].changes[0].name, "git");
                        Ok(())
                    })
            },
        )
    }

    #[cfg(all(feature = "arch", debug_assertions))]
    #[test]
    #[serial_test::serial]
    fn only_arch_allows_recursive_mock_removal() {
        for distro in ["arch", "debian", "ubuntu", "fedora", "macos"] {
            temp_env::with_vars(
                [
                    ("OMG_TEST_MODE", Some("1")),
                    ("OMG_TEST_DISTRO", Some(distro)),
                ],
                || {
                    assert_eq!(
                        crate::package_managers::resolve_backend().unwrap(),
                        crate::package_managers::Backend::Mock
                    );
                    validate_removal_mode(false).unwrap();
                    if distro == "arch" {
                        validate_removal_mode(true).unwrap();
                    } else {
                        let error = validate_removal_mode(true).unwrap_err();
                        assert!(
                            error
                                .to_string()
                                .contains("Recursive removal is not supported"),
                            "{distro}: {error}"
                        );
                    }
                },
            );
        }
    }

    #[cfg(not(feature = "arch"))]
    #[serial_test::serial]
    #[test]
    fn unsupported_backends_reject_recursive_removal() {
        if let Err(selection_error) = crate::package_managers::resolve_backend() {
            for recursive in [false, true] {
                let error = validate_removal_mode(recursive)
                    .expect_err("a missing live backend must refuse every removal mode");
                assert_eq!(error.to_string(), selection_error.to_string());
            }
            return;
        }
        validate_removal_mode(false).unwrap();
        let error = validate_removal_mode(true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Recursive removal is not supported")
        );
    }
}
