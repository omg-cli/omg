//! Merge and persist dpkg status paragraphs for installation and removal.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result};

use super::super::debian_arch;
use super::Transaction;

impl Transaction {
    /// Merge `entries` into the dpkg status file atomically.
    ///
    /// Takes a rollback backup first (registered in `self.backups`), replaces
    /// any existing paragraph for the same package and architecture, and persists via
    /// temp-file + rename so a crash cannot truncate the database.
    pub(super) fn record_dpkg_status_entries_at(
        &mut self,
        status_path: &Path,
        entries: &[(String, String)],
        temp_dir: &Path,
    ) -> Result<()> {
        // A byte snapshot cannot restore a symlink, hard-link relationship,
        // or the absence of a status file.
        let metadata = fs::symlink_metadata(status_path)
            .context("Failed to inspect dpkg status file before backup")?;
        anyhow::ensure!(
            metadata.is_file() && metadata.nlink() == 1,
            "Expected a regular dpkg status file with a single link at {}",
            status_path.display()
        );
        let current = fs::read_to_string(status_path).context("Failed to read dpkg status file")?;
        let updated = merge_status_entries(&current, entries)?;

        // Integrity-bound persisted data: snapshot for rollback before the
        // first mutation of this transaction.
        let backup_path = temp_dir.join("dpkg-status.pre-transaction");
        let mut backup = fs::File::create_new(&backup_path).with_context(|| {
            format!(
                "Failed to create dpkg status backup {}",
                backup_path.display()
            )
        })?;
        backup
            .write_all(current.as_bytes())
            .context("Failed to back up dpkg status")?;
        backup
            .sync_all()
            .context("Failed to sync dpkg status backup")?;
        self.backups.insert(status_path.to_path_buf(), backup_path);

        crate::core::safe_ops::atomic_write_file_sync(status_path, updated.as_bytes())
            .context("Failed to persist updated dpkg status")?;

        tracing::debug!("Merged {} dpkg status entries atomically", entries.len());
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DpkgPackageIdentity {
    name: String,
    architecture: String,
}

/// Merge new dpkg status paragraphs into `current`.
///
/// Existing paragraphs whose `(Package, Architecture)` identity appears in
/// `entries` are replaced by the matching new entry; all other paragraphs are
/// preserved. `Architecture: all` and legacy archless records share the
/// native replacement slot. An update must not leave a non-tombstone
/// architecture-independent package alongside another non-tombstone instance.
/// This is a narrow guard, not general dpkg validation. New entries append in order.
pub(super) fn merge_status_entries(current: &str, entries: &[(String, String)]) -> Result<String> {
    let mut pending_by_identity = HashMap::new();
    let mut pending = vec![true; entries.len()];
    for (index, (name, entry)) in entries.iter().enumerate() {
        if let Some(identity) = status_entry_identity(entry, Some(name))
            && let Some(previous) = pending_by_identity.insert(identity, index)
        {
            // Keep the last update for each distinct dpkg identity.
            pending[previous] = false;
        }
    }

    let mut out = String::with_capacity(current.len() + 512);
    for paragraph in current.split("\n\n") {
        if paragraph.trim().is_empty() {
            continue;
        }
        let identity = status_entry_identity(paragraph, None);
        let replacement = identity.and_then(|identity| pending_by_identity.remove(&identity));
        if let Some(index) = replacement {
            pending[index] = false;
            out.push_str(&entries[index].1);
        } else {
            out.push_str(paragraph);
            out.push('\n');
        }
        out.push('\n');
    }

    for (index, (_, entry)) in entries.iter().enumerate() {
        if pending[index] {
            out.push_str(entry);
            out.push('\n');
        }
    }

    let updated_names: std::collections::HashSet<_> = entries
        .iter()
        .map(|(name, entry)| status_entry_field(entry, "Package").unwrap_or(name))
        .collect();
    let mut seen = HashMap::new();
    for paragraph in out.split("\n\n") {
        if let Some(name) = status_entry_field(paragraph, "Package")
            && updated_names.contains(name)
            && status_entry_field(paragraph, "Status")
                .and_then(|status| status.split_whitespace().nth(2))
                != Some("not-installed")
        {
            let independent = status_entry_field(paragraph, "Architecture") == Some("all");
            if let Some(previous_independent) = seen.insert(name, independent) {
                anyhow::ensure!(
                    !independent && !previous_independent,
                    "Cannot combine architecture-independent and other instances of {name}"
                );
            }
        }
    }
    Ok(out)
}

fn status_entry_field<'a>(paragraph: &'a str, key: &str) -> Option<&'a str> {
    paragraph
        .lines()
        .filter(|line| !line.starts_with([' ', '\t']))
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
}

fn status_entry_identity(
    paragraph: &str,
    fallback_name: Option<&str>,
) -> Option<DpkgPackageIdentity> {
    let name = status_entry_field(paragraph, "Package").or(fallback_name)?;
    let architecture = match status_entry_field(paragraph, "Architecture") {
        Some(architecture) if architecture != "all" => architecture,
        _ => debian_arch(),
    };

    Some(DpkgPackageIdentity {
        name: name.to_owned(),
        architecture: architecture.to_owned(),
    })
}

/// Prepare a status entry from a control file (for batched writing)
pub(super) fn prepare_status_entry(control_file: &Path) -> Result<String> {
    let control_content = fs::read_to_string(control_file)?;
    let has_status = control_content
        .lines()
        .any(|line| line.starts_with("Status:"));
    let mut result = String::new();

    for line in control_content.lines() {
        if line.starts_with("Status:") {
            result.push_str("Status: install ok installed\n");
        } else {
            result.push_str(line);
            result.push('\n');
            if !has_status && line.starts_with("Package:") {
                result.push_str("Status: install ok installed\n");
            }
        }
    }
    Ok(result)
}

/// Update /var/lib/dpkg/status to mark package as removed (config-files state)
pub(super) fn update_dpkg_status_for_removal(package_name: &str) -> Result<()> {
    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    // Read entire status file
    let status_content =
        fs::read_to_string(status_path).context("Failed to read dpkg status file")?;

    // Parse and update the package paragraph
    let mut updated_content = String::with_capacity(status_content.len());
    let mut in_target_package = false;
    let mut found_package = false;

    for line in status_content.lines() {
        if line.is_empty() {
            // End of paragraph
            in_target_package = false;
            updated_content.push('\n');
        } else if let Some(pkg) = line.strip_prefix("Package: ") {
            in_target_package = pkg.trim() == package_name;
            if in_target_package {
                found_package = true;
            }
            updated_content.push_str(line);
            updated_content.push('\n');
        } else if in_target_package && line.starts_with("Status: ") {
            // Update status from "install ok installed" to "deinstall ok config-files"
            updated_content.push_str("Status: deinstall ok config-files\n");
        } else {
            updated_content.push_str(line);
            updated_content.push('\n');
        }
    }

    if !found_package {
        anyhow::bail!("Package {package_name} not found in dpkg status");
    }

    crate::core::safe_ops::atomic_write_file_sync(status_path, updated_content.as_bytes())
        .context("Failed to persist updated status file")?;

    tracing::debug!(
        "Updated dpkg status for {} to config-files state",
        package_name
    );
    Ok(())
}
