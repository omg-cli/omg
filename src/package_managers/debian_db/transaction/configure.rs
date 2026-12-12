//! Register unpacked files and metadata before running postinst scripts.

use std::path::Path;

use anyhow::{Context, Result};

use super::Transaction;
use super::info::{copy_control_file, write_dpkg_file_list};
use super::scripts::run_maintainer_script;
use super::status::prepare_status_entry;

impl Transaction {
    /// Configure all unpacked packages
    ///
    /// dpkg status updates are merged and written atomically: existing
    /// paragraphs for the same package and architecture are *replaced*, and a
    /// pre-transaction copy of the status file is
    /// recorded for rollback before the first write.
    pub(super) fn configure_packages(&mut self, root: &Path) -> Result<()> {
        let temp_dir = self.transaction_temp_dir()?;
        let dpkg_dir = root.join("var/lib/dpkg");
        let info_dir = dpkg_dir.join("info");

        // Collect status and dpkg metadata before running postinst. Maintainer
        // scripts may query their own status or conffile registration.
        let mut status_entries: Vec<(String, String)> = Vec::new();
        let mut control_files_to_copy = Vec::new();
        let mut postinst_scripts = Vec::new();

        for action in self.to_install.iter().chain(self.to_upgrade.iter()) {
            let extract_dir = temp_dir.join(&action.name);
            let control_dir = extract_dir.join("DEBIAN");

            let control_file = control_dir.join("control");
            let entry = prepare_status_entry(&control_file)
                .with_context(|| format!("preparing dpkg status entry for {}", action.name))?;
            status_entries.push((action.name.clone(), entry));

            for extension in [
                "conffiles",
                "md5sums",
                "preinst",
                "postinst",
                "prerm",
                "postrm",
                "triggers",
                "shlibs",
            ] {
                let source = control_dir.join(extension);
                if source.exists() {
                    let destination = info_dir.join(format!("{}.{}", action.name, extension));
                    control_files_to_copy.push((source, destination));
                }
            }

            let postinst = control_dir.join("postinst");
            if postinst.exists() {
                postinst_scripts.push((postinst, action.name.clone()));
            }
        }

        let package_names: Vec<String> = self
            .to_install
            .iter()
            .chain(self.to_upgrade.iter())
            .map(|action| action.name.clone())
            .collect();
        for package_name in package_names {
            let package_files = self
                .installed_files_by_package
                .get(&package_name)
                .with_context(|| format!("missing extracted file list for {package_name}"))?;
            write_dpkg_file_list(
                &info_dir,
                &package_name,
                package_files,
                &mut self.installed_files,
            )?;
        }

        for (source, destination) in control_files_to_copy {
            copy_control_file(&source, &destination, &mut self.installed_files)?;
        }

        if !status_entries.is_empty() {
            self.record_dpkg_status_entries_at(
                &dpkg_dir.join("status"),
                &status_entries,
                &temp_dir,
            )?;
        }

        for (postinst, package_name) in postinst_scripts {
            run_maintainer_script(&postinst, &package_name, "configure")?;
        }

        Ok(())
    }
}
