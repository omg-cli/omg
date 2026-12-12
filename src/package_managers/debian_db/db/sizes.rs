//! Installed sizes and direct dependencies from a single stable dpkg snapshot.

use std::path::Path;

use ahash::AHashMap;
use anyhow::{Context, Result};

use super::native::status_paragraphs;
use super::status::{read_dpkg_status, status_dependency_names, status_paragraph_is_installed};

fn read_size_status() -> Result<String> {
    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }
    read_dpkg_status(status_path)
}

/// Installed-Size is recorded in KiB; convert to bytes with overflow checks.
fn status_size_bytes(size_str: &str, package_name: &str) -> Result<i64> {
    let kib = size_str
        .trim()
        .parse::<i64>()
        .with_context(|| format!("invalid Installed-Size for {package_name}: {size_str}"))?;
    anyhow::ensure!(
        kib >= 0,
        "invalid Installed-Size for {package_name}: {size_str}"
    );
    kib.checked_mul(1024)
        .with_context(|| format!("Installed-Size overflow for {package_name}: {size_str}"))
}

pub(super) fn package_size_from_status(content: &str, package_name: &str) -> Result<Option<i64>> {
    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }
        let mut in_package = false;
        for line in paragraph.lines() {
            if let Some(pkg) = line.strip_prefix("Package: ") {
                in_package = pkg.trim() == package_name;
            } else if in_package && let Some(size_str) = line.strip_prefix("Installed-Size: ") {
                return Ok(Some(status_size_bytes(size_str, package_name)?));
            }
        }
    }

    Ok(None)
}

pub(super) fn packages_with_sizes_from_status(content: &str) -> Result<Vec<(String, i64)>> {
    let mut results = Vec::new();

    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }
        let mut current_pkg = String::new();
        let mut current_size: i64 = 0;

        for line in paragraph.lines() {
            if let Some(pkg) = line.strip_prefix("Package: ") {
                current_pkg = pkg.trim().to_string();
            } else if let Some(size_str) = line.strip_prefix("Installed-Size: ") {
                current_size = status_size_bytes(size_str, &current_pkg)?;
            }
        }

        if !current_pkg.is_empty() && current_size > 0 {
            results.push((current_pkg, current_size));
        }
    }

    Ok(results)
}

/// Get package size from `/var/lib/dpkg/status`.
/// Returns `Ok(None)` if the package is not present.
pub fn get_package_size(package_name: &str) -> Result<Option<i64>> {
    if crate::core::paths::test_mode() {
        return Ok(Some(1024 * 1024));
    }

    let content = read_size_status()?;
    package_size_from_status(&content, package_name)
}

/// Get all packages with their sizes from `/var/lib/dpkg/status`
/// Returns `Vec<(package_name, size_in_bytes)>`
pub fn get_all_packages_with_sizes() -> Result<Vec<(String, i64)>> {
    if crate::core::paths::test_mode() {
        return Ok(vec![
            ("apt".to_string(), 4 * 1024 * 1024),
            ("vim".to_string(), 3 * 1024 * 1024),
        ]);
    }

    let content = read_size_status()?;
    packages_with_sizes_from_status(&content)
}

/// Return the installed root size and sized direct dependencies in control-file order.
pub fn package_size_tree(name: &str) -> Result<(i64, Vec<(String, i64)>)> {
    if crate::core::paths::test_mode() {
        return Ok((1024 * 1024, vec![("libc6".to_owned(), 1024 * 1024)]));
    }

    package_size_tree_from_status(&read_size_status()?, name)
}

fn package_size_tree_from_status(content: &str, name: &str) -> Result<(i64, Vec<(String, i64)>)> {
    // Match the standalone lookups on multi-arch installs. The first sized
    // record supplies the size and the last installed record supplies the deps.
    let mut sizes = AHashMap::new();
    let mut root = None;
    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }
        let mut current = None;
        for line in paragraph.lines() {
            if let Some(pkg) = line.strip_prefix("Package: ") {
                current = Some(pkg.trim());
            } else if let Some(pkg) = current
                && let Some(raw) = line.strip_prefix("Installed-Size: ")
            {
                // Defer validation so unrelated malformed sizes cannot fail this query.
                sizes.entry(pkg).or_insert(raw);
            }
        }
        if current == Some(name) {
            root = Some(paragraph);
        }
    }

    let raw = sizes
        .get(name)
        .with_context(|| format!("Package '{name}' is not installed"))?;
    let size = status_size_bytes(raw, name)?;
    let mut dependencies = Vec::new();
    if let Some(paragraph) = root {
        for dep in status_dependency_names(paragraph, &["Depends", "Pre-Depends"]) {
            if let Some(raw) = sizes.get(dep.as_str()) {
                let bytes = status_size_bytes(raw, &dep)?;
                dependencies.push((dep, bytes));
            }
        }
    }
    Ok((size, dependencies))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_preserves_multiarch_selection_and_direct_dependency_order() -> Result<()> {
        let status = concat!(
            "Package: root\r\nStatus: install ok installed\r\nArchitecture: amd64\r\n",
            "Installed-Size: 12\r\nDepends: ignored\r\n\r\n",
            "Package: first\nStatus: install ok installed\nInstalled-Size: 4\n\n",
            "Package: first\nStatus: install ok installed\nInstalled-Size: 40\n\n",
            "Package: ignored\nStatus: install ok installed\nInstalled-Size: bad\n\n",
            "Package: gone\nStatus: deinstall ok config-files\nInstalled-Size: 7\n\n",
            "Package: absent-size\nStatus: install ok installed\n\n",
            "Package: root\nStatus: hold ok installed\nArchitecture: i386\n",
            "Installed-Size: 33\nPre-Depends: first:any (>= 1), gone\n",
            "Depends: missing |\n zero, absent-size, first:native\n\n",
            "Package: zero\nStatus: install ok installed\nInstalled-Size: 0",
        );
        let (root, deps) = package_size_tree_from_status(status, "root")?;
        assert_eq!(root, 12 * 1024);
        assert_eq!(
            deps,
            vec![
                ("first".to_owned(), 4096),
                ("zero".to_owned(), 0),
                ("first".to_owned(), 4096),
            ]
        );
        for missing in ["absent-size", "gone", "missing"] {
            assert!(package_size_tree_from_status(status, missing).is_err());
        }
        Ok(())
    }

    #[test]
    fn size_queries_reject_negative_invalid_and_overflowing_sizes() {
        for invalid in ["-1", "bad", "9007199254740992"] {
            let status = format!(
                "Package: root\nStatus: install ok installed\nInstalled-Size: 0\nDepends: dep\n\n\
                 Package: dep\nStatus: install ok installed\nInstalled-Size: {invalid}"
            );
            assert!(package_size_tree_from_status(&status, "root").is_err());
            assert!(package_size_tree_from_status(&status, "dep").is_err());
            assert!(package_size_from_status(&status, "dep").is_err());
            assert!(packages_with_sizes_from_status(&status).is_err());
        }
    }

    #[test]
    fn mixed_blank_lines_keep_ownership_of_installed_bytes() -> Result<()> {
        for separator in ["\n\n", "\n\r\n", "\r\n\n", "\r\n\r\n"] {
            let status = format!(
                "Package: apt\nStatus: install ok installed\nInstalled-Size: 4{separator}Package: gone\nStatus: deinstall ok config-files\nInstalled-Size: 9"
            );
            assert_eq!(
                packages_with_sizes_from_status(&status)?,
                [("apt".into(), 4096)],
                "{separator:?}"
            );
            assert_eq!(package_size_from_status(&status, "gone")?, None);
        }
        Ok(())
    }

    #[test]
    fn sizes_use_deb822_field_boundaries_in_every_query() -> Result<()> {
        let data = concat!(
            "Installed-Size:\t12\nPackage:apt\nStatus: install ok installed\n",
            "Description: unrelated\n Installed-Size: 66\nDepends: libc6(>= 2.0)\n\n",
            "package: libc6\nstatus:\thold ok installed\ninstalled-size:4"
        );
        assert_eq!(package_size_from_status(data, "apt")?, Some(12 * 1024));
        assert_eq!(
            packages_with_sizes_from_status(data)?,
            [("apt".into(), 12 * 1024), ("libc6".into(), 4096)]
        );
        assert_eq!(
            package_size_tree_from_status(data, "apt")?,
            (12 * 1024, vec![("libc6".into(), 4096)])
        );
        Ok(())
    }
}
