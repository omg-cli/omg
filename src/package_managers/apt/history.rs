//! Native removal history and exact Debian rollback verification.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};

use super::AptPackageManager;
use crate::core::history::{HistoryManager, PackageChange, Transaction, TransactionType};
use crate::package_managers::{PackageManager, types::RemovalPackage};

type Inventory = BTreeMap<(String, String), String>;

async fn installed_versions(manager: &AptPackageManager) -> Result<Inventory> {
    // Read dpkg directly. The ordinary package list can collapse siblings
    // or return a cached version from before the transaction.
    manager
        .security_inventory()
        .await?
        .into_iter()
        .map(|package| {
            let arch = package.architecture.context("Missing dpkg architecture")?;
            Ok(((package.name, arch), package.version))
        })
        .collect()
}

fn expected_removal(
    mut before: Inventory,
    plan: &[RemovalPackage],
) -> Result<(Inventory, Vec<PackageChange>)> {
    ensure!(!plan.is_empty(), "APT selected no packages for removal");
    let mut changes = Vec::with_capacity(plan.len());
    for row in plan {
        let (name, arch) = row
            .name
            .split_once(':')
            .context("APT removal plan lacks architecture")?;
        let identity = (name.to_owned(), arch.to_owned());
        ensure!(
            before.remove(&identity).as_ref() == Some(&row.version),
            "Installed package {} no longer matches the APT removal plan",
            row.name
        );
        changes.push(PackageChange {
            name: identity.0,
            architecture: Some(identity.1),
            old_version: Some(row.version.clone()),
            new_version: None,
            source: "apt".into(),
        });
    }
    Ok((before, changes))
}

impl AptPackageManager {
    pub(crate) async fn remove_with_history(
        &self,
        packages: &[String],
        reviewed: Option<&[RemovalPackage]>,
        history: &HistoryManager,
    ) -> Result<()> {
        let plan = self.removal_plan(packages).await?;
        if let Some(reviewed) = reviewed {
            super::verify_removal_plan(reviewed, &plan)?;
        }
        let before = installed_versions(self).await?;
        let (expected, mut changes) = expected_removal(before, &plan)?;
        let operation = Self::execute_removal(packages, plan).await;
        // dpkg may have applied only part of the plan before reporting an error.
        let after = installed_versions(self).await;
        let result = verify_removal(&expected, &mut changes, operation, after);
        history.finish_operation(TransactionType::Remove, changes, result)
    }
}

fn verify_removal(
    expected: &Inventory,
    changes: &mut Vec<PackageChange>,
    operation: Result<()>,
    after: Result<Inventory>,
) -> Result<()> {
    let after = match after {
        Ok(after) => after,
        Err(error) => {
            // An unreadable or incomplete status database proves no removals.
            changes.clear();
            return match operation {
                Ok(()) => Err(error).context("Cannot verify APT removal"),
                Err(operation_error) => {
                    Err(operation_error).context(format!("Cannot verify APT removal: {error:#}"))
                }
            };
        }
    };
    changes.retain(|change| {
        change
            .architecture
            .as_ref()
            .is_some_and(|arch| !after.contains_key(&(change.name.clone(), arch.clone())))
    });
    operation?;
    // Fail on any extra install, removal, version or architecture change.
    ensure!(
        &after == expected,
        "Installed dpkg inventory differs from the APT removal plan. Review dpkg history before attempting rollback."
    );
    Ok(())
}

fn restore_targets(kind: TransactionType, changes: &[PackageChange]) -> Result<Vec<String>> {
    let mut targets = Vec::with_capacity(changes.len());
    for change in changes {
        let version = change
            .old_version
            .as_deref()
            .context("Missing APT rollback version")?;
        let name = &change.name;
        let target = match change.architecture.as_deref() {
            None if kind == TransactionType::Remove => anyhow::bail!(
                "Legacy removal history lacks the complete APT removal set and architecture for {name}. Review dpkg history before restoring manually."
            ),
            // An architecture-independent package lives under APT's native
            // selector. Its installed architecture must still verify as all.
            Some("all") | None => format!("{name}={version}"),
            Some(arch) => format!("{name}:{arch}={version}"),
        };
        targets.push(target);
    }
    crate::core::security::validate_debian_package_specs(&targets)?;
    Ok(targets)
}

fn verify_restoration(changes: &[PackageChange], installed: &Inventory) -> Result<()> {
    for change in changes {
        let observed = if let Some(arch) = &change.architecture {
            installed.get(&(change.name.clone(), arch.clone()))
        } else {
            let mut matches = installed
                .iter()
                .filter(|((name, _), _)| name == &change.name);
            let first = matches.next().map(|(_, version)| version);
            first.filter(|_| matches.next().is_none())
        };
        ensure!(
            observed.is_some() && observed == change.old_version.as_ref(),
            "APT rollback could not verify {} at version {}",
            change.display_name(),
            change.old_version.as_deref().unwrap_or("unknown")
        );
    }
    Ok(())
}

fn expected_restoration(
    mut before: Inventory,
    additions: Inventory,
    changes: &[PackageChange],
) -> Result<Inventory> {
    // The normal install review can approve newly required dependencies.
    // Existing builds, including a reinstalled target, must be left alone.
    verify_restoration(changes, &additions)
        .context("APT cannot restore every removed build. Check current packages and available versions before restoring manually.")?;
    for (identity, version) in additions {
        ensure!(
            !before.contains_key(&identity),
            "APT rollback would replace {}:{}. Review installed versions before restoring manually.",
            identity.0,
            identity.1
        );
        before.insert(identity, version);
    }
    Ok(before)
}

async fn restoration_additions(targets: Vec<String>) -> Result<Inventory> {
    tokio::task::spawn_blocking(move || {
        let (_guard, cache) = super::open_cache_inner(&[], false)?;
        super::plan_apt_install(&cache, &targets)
            .context("Cannot resolve the recorded APT versions. Check available versions and dependencies before restoring manually.")?;
        cache.get_changes(false).map(|package| {
            ensure!(
                !package.marked_delete() && !package.is_installed(),
                "APT rollback would change installed package {}. Inspect apt-get -s install before restoring manually.",
                package.fullname(false)
            );
            let version = package.install_version().context("Missing APT restoration candidate")?;
            Ok(((package.name().to_owned(), version.arch().to_owned()), version.version().to_owned()))
        }).collect()
    })
    .await
    .context("APT rollback simulation task failed")?
}

fn observed_restorations(changes: &[PackageChange], after: &Inventory) -> Vec<PackageChange> {
    changes
        .iter()
        .filter(|change| verify_restoration(std::slice::from_ref(*change), after).is_ok())
        .map(|change| PackageChange {
            name: change.name.clone(),
            architecture: change.architecture.clone(),
            old_version: None,
            new_version: change.old_version.clone(),
            source: "rollback".into(),
        })
        .collect()
}

impl AptPackageManager {
    pub(crate) async fn restore_with_history(
        &self,
        target: &Transaction,
        history: &HistoryManager,
    ) -> Result<()> {
        let targets = restore_targets(target.transaction_type, &target.changes)?;
        let expected = if target.transaction_type == TransactionType::Remove {
            Some(expected_restoration(
                installed_versions(self).await?,
                restoration_additions(targets.clone()).await?,
                &target.changes,
            )?)
        } else {
            None
        };
        let operation = self.install(&targets).await;
        let after = installed_versions(self).await;
        let restored = after.as_ref().map_or_else(
            |_| Vec::new(),
            |inventory| observed_restorations(&target.changes, inventory),
        );
        let result = operation.and_then(|()| {
            let after = after.context("Cannot verify APT rollback. Review dpkg history.")?;
            verify_restoration(&target.changes, &after)?;
            if let Some(expected) = expected {
                ensure!(
                    expected == after,
                    "Installed packages differ from the APT rollback plan. Review dpkg history before retrying."
                );
            }
            Ok(())
        });
        history.finish_operation(TransactionType::Install, restored, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(name: &str, arch: &str, version: &str) -> ((String, String), String) {
        ((name.into(), arch.into()), version.into())
    }

    #[test]
    fn apt_removal_rollback_requires_each_removed_build_and_version() -> Result<()> {
        let plan = [
            RemovalPackage {
                name: "library:i386".into(),
                version: "2:1.0-1".into(),
            },
            RemovalPackage {
                name: "application:all".into(),
                version: "3.0".into(),
            },
        ];
        let original = Inventory::from([
            installed("library", "amd64", "2:1.0-1"),
            installed("library", "i386", "2:1.0-1"),
            installed("application", "all", "3.0"),
        ]);
        let after = Inventory::from([installed("library", "amd64", "2:1.0-1")]);
        let (expected, changes) = expected_removal(original.clone(), &plan)?;
        assert_eq!(expected, after);
        assert_eq!(
            restore_targets(TransactionType::Remove, &changes)?,
            ["library:i386=2:1.0-1", "application=3.0"]
        );
        let mut partial = after.clone();
        partial.extend([installed("library", "i386", "2:1.0-1")]);
        assert!(verify_restoration(&changes, &partial).is_err());
        partial.extend([installed("application", "all", "4.0")]);
        assert!(verify_restoration(&changes, &partial).is_err());
        verify_restoration(&changes, &original)?;
        let wrong_arch = Inventory::from([
            installed("application", "all", "3.0"),
            installed("library", "amd64", "2:1.0-1"),
        ]);
        assert!(verify_restoration(&changes, &wrong_arch).is_err());
        let (incomplete, _) = expected_removal(original.clone(), &plan[..1])?;
        assert_ne!(incomplete, after);
        assert!(expected_removal(after, &plan).is_err());
        let mut stale = original;
        stale.extend([installed("library", "i386", "2:1.1-1")]);
        assert!(expected_removal(stale, &plan).is_err());
        Ok(())
    }

    #[test]
    fn apt_partial_removal_records_only_verified_missing_builds() -> Result<()> {
        let before = Inventory::from([
            installed("library", "amd64", "1"),
            installed("library", "i386", "1"),
            installed("application", "all", "2"),
        ]);
        let plan = [
            RemovalPackage {
                name: "library:i386".into(),
                version: "1".into(),
            },
            RemovalPackage {
                name: "application:all".into(),
                version: "2".into(),
            },
        ];
        let (expected, planned) = expected_removal(before.clone(), &plan)?;
        let mut partial = before;
        partial.remove(&("library".into(), "i386".into()));
        for operation in [Ok(()), Err(anyhow::anyhow!("dpkg failed"))] {
            let mut changes = planned.clone();
            assert!(
                verify_removal(&expected, &mut changes, operation, Ok(partial.clone())).is_err()
            );
            assert_eq!(changes, planned[..1]);
        }
        let mut changes = planned.clone();
        let error = verify_removal(
            &expected,
            &mut changes,
            Err(anyhow::anyhow!("dpkg failed")),
            Err(anyhow::anyhow!("incomplete status")),
        )
        .unwrap_err();
        assert!(changes.is_empty());
        let message = format!("{error:#}");
        assert!(message.contains("dpkg failed") && message.contains("incomplete status"));

        let mut changes = planned.clone();
        verify_removal(&expected, &mut changes, Ok(()), Ok(expected.clone()))?;
        assert_eq!(changes, planned);
        Ok(())
    }

    #[test]
    fn apt_restoration_allows_new_dependencies_but_preserves_installed_siblings() -> Result<()> {
        let before = Inventory::from([installed("library", "amd64", "1")]);
        let additions = Inventory::from([
            installed("library", "i386", "1"),
            installed("dependency", "all", "2"),
        ]);
        let changes = [PackageChange {
            name: "library".into(),
            architecture: Some("i386".into()),
            old_version: Some("1".into()),
            new_version: None,
            source: "apt".into(),
        }];
        let expected = expected_restoration(before.clone(), additions.clone(), &changes)?;
        assert_eq!(expected.len(), 3);
        assert!(observed_restorations(&changes, &before).is_empty());
        let observed = observed_restorations(&changes, &expected);
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].architecture.as_deref(), Some("i386"));
        assert_eq!(observed[0].new_version.as_deref(), Some("1"));
        let mut wrong = additions.clone();
        wrong.extend([installed("library", "i386", "2")]);
        assert!(observed_restorations(&changes, &wrong).is_empty());
        assert!(expected_restoration(before.clone(), wrong, &changes).is_err());
        let mut replaces_sibling = additions;
        replaces_sibling.extend([installed("library", "amd64", "2")]);
        assert!(expected_restoration(before, replaces_sibling, &changes).is_err());
        Ok(())
    }

    #[test]
    fn apt_legacy_removal_cannot_claim_a_complete_rollback() {
        let changes = [PackageChange {
            name: "library".into(),
            architecture: None,
            old_version: Some("1.0".into()),
            new_version: None,
            source: "apt".into(),
        }];
        assert!(restore_targets(TransactionType::Remove, &changes).is_err());
    }
}
