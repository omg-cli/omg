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

#[derive(Clone, Copy)]
enum SizeField<'a> {
    Value(&'a str),
    Duplicate,
}

/// Installed-Size is recorded in KiB; convert to bytes with overflow checks.
fn status_size_bytes(field: SizeField<'_>, package_name: &str) -> Result<i64> {
    let SizeField::Value(size_str) = field else {
        anyhow::bail!("duplicate Installed-Size for {package_name}");
    };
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

fn installed_sizes(content: &str) -> impl Iterator<Item = (&str, Option<SizeField<'_>>, &str)> {
    status_paragraphs(content).filter_map(|paragraph| {
        if !status_paragraph_is_installed(paragraph) {
            return None;
        }
        let mut name = None;
        let mut size = None;
        for line in paragraph.lines() {
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            if field.eq_ignore_ascii_case("Package") {
                name = Some(value.trim());
            } else if field.eq_ignore_ascii_case("Installed-Size") {
                size = Some(if size.is_some() {
                    SizeField::Duplicate
                } else {
                    SizeField::Value(value)
                });
            }
        }
        Some((name.filter(|name| !name.is_empty())?, size, paragraph))
    })
}

pub(super) fn package_size_from_status(content: &str, package_name: &str) -> Result<Option<i64>> {
    installed_sizes(content)
        .find_map(|(name, size, _)| size.filter(|_| name == package_name))
        .map(|raw| status_size_bytes(raw, package_name))
        .transpose()
}

pub(super) fn packages_with_sizes_from_status(content: &str) -> Result<Vec<(String, i64)>> {
    let mut results = Vec::new();
    for (name, size, _) in installed_sizes(content) {
        if let Some(raw) = size {
            let bytes = status_size_bytes(raw, name)?;
            if bytes > 0 {
                results.push((name.to_owned(), bytes));
            }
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

/// Get package size and deduplicated direct dependency sizes from a single
/// snapshot of the current dpkg status database.
/// Returns `Ok(None)` if the package is not installed.
pub fn get_package_size_tree(package_name: &str) -> Result<Option<(i64, Vec<(String, i64)>)>> {
    if crate::core::paths::test_mode() {
        return Ok(Some((
            1024 * 1024,
            vec![("libc6".to_string(), 1024 * 1024)],
        )));
    }

    let content = read_size_status()?;
    let host_arch = super::debian_arch();
    let mut size_by_identity: AHashMap<(&str, &str), i64> = AHashMap::new();
    let mut size_by_name: AHashMap<&str, i64> = AHashMap::new();
    let mut target_size: Option<i64> = None;
    let mut target_deps: Vec<String> = Vec::new();
    let mut seen_deps: ahash::AHashSet<String> = ahash::AHashSet::new();

    for (pkg, size, paragraph) in installed_sizes(&content) {
        let arch = super::native::control_field(paragraph, "Architecture").unwrap_or("all");
        let parsed_size = size.map(|raw| status_size_bytes(raw, pkg)).transpose()?;

        if let Some(size) = parsed_size {
            size_by_identity.insert((pkg, arch), size);
            if arch == host_arch || !size_by_name.contains_key(pkg) {
                size_by_name.insert(pkg, size);
            }
        }

        if pkg == package_name {
            if let Some(size) = parsed_size
                && (arch == host_arch || target_size.is_none())
            {
                target_size = Some(size);
            }
            for dep in status_dependency_names(paragraph, &["Depends", "Pre-Depends"]) {
                if seen_deps.insert(dep.clone()) {
                    target_deps.push(dep);
                }
            }
        }
    }

    let Some(pkg_size) = target_size else {
        return Ok(None);
    };

    let dep_sizes = target_deps
        .into_iter()
        .filter_map(|dep_name| {
            let dep_size = size_by_identity
                .get(&(dep_name.as_str(), host_arch))
                .or_else(|| size_by_identity.get(&(dep_name.as_str(), "all")))
                .or_else(|| size_by_name.get(dep_name.as_str()))
                .copied()?;
            Some((dep_name, dep_size))
        })
        .collect();

    Ok(Some((pkg_size, dep_sizes)))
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
    for (pkg, size, paragraph) in installed_sizes(content) {
        if let Some(raw) = size {
            // An unrelated malformed size must not fail this query.
            sizes.entry(pkg).or_insert(raw);
        }
        if pkg == name {
            root = Some(paragraph);
        }
    }

    let raw = sizes
        .get(name)
        .with_context(|| format!("Package '{name}' is not installed"))?;
    let size = status_size_bytes(*raw, name)?;
    let mut dependencies = Vec::new();
    if let Some(paragraph) = root {
        for dep in status_dependency_names(paragraph, &["Depends", "Pre-Depends"]) {
            if let Some(raw) = sizes.get(dep.as_str()) {
                let bytes = status_size_bytes(*raw, &dep)?;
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

    #[test]
    fn duplicate_sizes_fail_only_when_the_package_is_used() -> Result<()> {
        for repeated in ["Installed-Size: bad", "installed-size:\t88"] {
            let status = format!(
                "Package: good\nStatus: install ok installed\nInstalled-Size: 1\n\n\
                 Package: bad\nStatus: install ok installed\nInstalled-Size: 4\n{repeated}\n\n\
                 Package: consumer\nStatus: install ok installed\nInstalled-Size: 2\nDepends: bad"
            );
            assert!(packages_with_sizes_from_status(&status).is_err());
            assert!(package_size_from_status(&status, "bad").is_err());
            assert!(package_size_tree_from_status(&status, "consumer").is_err());
            assert_eq!(
                package_size_tree_from_status(&status, "good")?,
                (1024, vec![])
            );
        }
        Ok(())
    }
}
