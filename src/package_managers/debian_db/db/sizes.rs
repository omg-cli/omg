//! Installed sizes and direct dependencies from a single stable dpkg snapshot.

use std::path::Path;

use ahash::AHashMap;
use anyhow::{Context, Result};

use super::native::status_paragraphs;
use super::status::{read_dpkg_status, status_paragraph_is_installed};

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

struct InstalledSizeRecord<'a> {
    name: &'a str,
    arch: &'a str,
    size: Option<SizeField<'a>>,
    paragraph: &'a str,
}

fn installed_sizes(content: &str) -> impl Iterator<Item = InstalledSizeRecord<'_>> {
    status_paragraphs(content).filter_map(|paragraph| {
        if !status_paragraph_is_installed(paragraph) {
            return None;
        }
        let mut name = None;
        let mut arch = None;
        let mut size = None;
        for line in paragraph.lines() {
            if line.starts_with([' ', '\t']) {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            if field.eq_ignore_ascii_case("Package") {
                name = Some(value.trim());
            } else if field.eq_ignore_ascii_case("Architecture") {
                arch = Some(value.trim());
            } else if field.eq_ignore_ascii_case("Installed-Size") {
                size = Some(if size.is_some() {
                    SizeField::Duplicate
                } else {
                    SizeField::Value(value)
                });
            }
        }
        Some(InstalledSizeRecord {
            name: name.filter(|name| !name.is_empty())?,
            arch: arch.unwrap_or(""),
            size,
            paragraph,
        })
    })
}

pub(super) fn package_size_from_status(content: &str, package_name: &str) -> Result<Option<i64>> {
    let host = super::debian_arch();
    let target = package_name.split_once(':');
    let mut fallback: Option<(u8, Option<SizeField<'_>>)> = None;

    for record in installed_sizes(content) {
        if let Some((target_name, target_arch)) = target {
            if record.name != target_name {
                continue;
            }
            if record.arch == target_arch {
                return record
                    .size
                    .map(|raw| status_size_bytes(raw, package_name))
                    .transpose();
            }
            if target_arch == host
                && (record.arch == "all" || record.arch.is_empty())
                && fallback.is_none()
            {
                fallback = Some((1, record.size));
            }
        } else {
            if record.name != package_name {
                continue;
            }
            if record.arch == host {
                return record
                    .size
                    .map(|raw| status_size_bytes(raw, package_name))
                    .transpose();
            }
            let rank = if record.arch == "all" || record.arch.is_empty() {
                1
            } else {
                2
            };
            if fallback.is_none_or(|(best_rank, _)| rank < best_rank) {
                fallback = Some((rank, record.size));
            }
        }
    }

    fallback
        .and_then(|(_, size)| size)
        .map(|raw| status_size_bytes(raw, package_name))
        .transpose()
}

pub(super) fn packages_with_sizes_from_status(content: &str) -> Result<Vec<(String, i64)>> {
    let mut results = Vec::new();
    for record in installed_sizes(content) {
        if let Some(raw) = record.size {
            let selector = super::DpkgPackageEntry::selector(record.name.to_owned(), record.arch);
            let bytes = status_size_bytes(raw, &selector)?;
            if bytes > 0 {
                results.push((selector, bytes));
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

    size_tree_for_selector(&read_size_status()?, package_name)
}

fn size_tree_for_selector(
    content: &str,
    selector: &str,
) -> Result<Option<(i64, Vec<(String, i64)>)>> {
    let host = super::debian_arch();
    let mut records = AHashMap::new();
    let mut first_arch = AHashMap::new();
    for record in installed_sizes(content) {
        if let Some(raw) = record.size {
            let arch = if record.arch.is_empty() {
                "all"
            } else {
                record.arch
            };
            records
                .entry((record.name, arch))
                .or_insert((arch, raw, record.paragraph));
            first_arch.entry(record.name).or_insert(arch);
        }
    }

    let lookup = |name: &str, preferred: &str, fallback: bool| {
        let exact = records.get(&(name, preferred)).copied();
        if exact.is_some() || (!fallback && preferred != host) {
            return exact;
        }
        let universal = records.get(&(name, "all")).copied();
        if universal.is_some() || !fallback {
            return universal;
        }
        records
            .get(&(name, host))
            .or_else(|| records.get(&(name, *first_arch.get(name)?)))
            .copied()
    };
    let root = match selector.split_once(':') {
        Some((name, arch)) => lookup(name, arch, false),
        None => lookup(selector, host, true),
    };
    let Some((arch, raw, paragraph)) = root else {
        return Ok(None);
    };
    let size = status_size_bytes(raw, selector)?;
    let mut dependencies = Vec::new();
    let mut seen = ahash::AHashSet::new();
    for dep in super::status::status_dependency_selectors(paragraph, &["Depends", "Pre-Depends"]) {
        let (base, preferred, fallback) = match dep.split_once(':') {
            Some((base, "native")) => (base, host, false),
            Some((base, "any")) => (base, host, true),
            Some((base, explicit)) => (base, explicit, false),
            None => (dep.as_str(), if arch == "all" { host } else { arch }, true),
        };
        if let Some((actual, field, _)) = lookup(base, preferred, fallback) {
            let label = super::DpkgPackageEntry::selector(base.to_owned(), actual);
            if seen.insert(label.clone()) {
                let bytes = status_size_bytes(field, &label)?;
                dependencies.push((label, bytes));
            }
        }
    }
    Ok(Some((size, dependencies)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_tree_uses_one_root_architecture_and_deduplicates_by_identity() -> Result<()> {
        let host = super::super::debian_arch();
        let status = format!(
            "Package: app\nStatus: install ok installed\nArchitecture: foreign\nInstalled-Size: 2\nDepends: lib, lib:foreign, lib:native\n\n\
             Package: app\nStatus: install ok installed\nArchitecture: {host}\nInstalled-Size: 1\nDepends: lib\n\n\
             Package: lib\nStatus: install ok installed\nArchitecture: {host}\nInstalled-Size: 3\n\n\
             Package: lib\nStatus: install ok installed\nArchitecture: foreign\nInstalled-Size: 4\n\n\
             Package: unrelated\nStatus: install ok installed\nInstalled-Size: bad"
        );
        assert_eq!(
            size_tree_for_selector(&status, "app")?,
            Some((1024, vec![("lib".into(), 3072)]))
        );
        assert_eq!(
            size_tree_for_selector(&status, "app:foreign")?,
            Some((
                2048,
                vec![("lib:foreign".into(), 4096), ("lib".into(), 3072)]
            ))
        );
        assert_eq!(size_tree_for_selector(&status, "app:absent")?, None);
        Ok(())
    }

    #[test]
    fn multiarch_sizes_preserve_foreign_selectors_and_resolve_host_and_all() -> Result<()> {
        let host = super::super::debian_arch();
        let foreign = if host == "i386" { "amd64" } else { "i386" };
        let status = format!(
            "Package: libdemo\nStatus: install ok installed\nArchitecture: {foreign}\nInstalled-Size: 2\n\n\
             Package: libdemo\nStatus: install ok installed\nArchitecture: {host}\nInstalled-Size: 5\n\n\
             Package: demo-doc\nStatus: install ok installed\nArchitecture: all\nInstalled-Size: 3\n"
        );
        assert_eq!(
            packages_with_sizes_from_status(&status)?,
            vec![
                (format!("libdemo:{foreign}"), 2048),
                ("libdemo".into(), 5120),
                ("demo-doc".into(), 3072),
            ]
        );
        assert_eq!(package_size_from_status(&status, "libdemo")?, Some(5120));
        assert_eq!(
            package_size_from_status(&status, &format!("libdemo:{host}"))?,
            Some(5120)
        );
        assert_eq!(
            package_size_from_status(&status, &format!("libdemo:{foreign}"))?,
            Some(2048)
        );
        assert_eq!(package_size_from_status(&status, "libdemo:absent")?, None);
        assert_eq!(package_size_from_status(&status, "demo-doc")?, Some(3072));
        assert_eq!(
            package_size_from_status(&status, &format!("demo-doc:{host}"))?,
            Some(3072)
        );
        assert_eq!(
            package_size_from_status(&status, &format!("demo-doc:{foreign}"))?,
            None
        );
        Ok(())
    }

    #[test]
    fn size_tree_handles_crlf_multiline_deps_and_absent_or_zero_sizes() -> Result<()> {
        let host = super::super::debian_arch();
        let status = format!(
            "Package: root\r\nStatus: install ok installed\r\nArchitecture: {host}\r\n\
             Installed-Size: 12\r\nPre-Depends: first:any (>= 1), gone\r\n\
             Depends: missing |\r\n zero, absent-size, first:native\r\n\r\n\
             Package: first\nStatus: install ok installed\nArchitecture: {host}\nInstalled-Size: 4\n\n\
             Package: gone\nStatus: deinstall ok config-files\nArchitecture: {host}\nInstalled-Size: 7\n\n\
             Package: absent-size\nStatus: install ok installed\nArchitecture: {host}\n\n\
             Package: zero\nStatus: install ok installed\nArchitecture: all\nInstalled-Size: 0"
        );
        assert_eq!(
            size_tree_for_selector(&status, "root")?,
            Some((
                12 * 1024,
                vec![("first".to_owned(), 4096), ("zero".to_owned(), 0)]
            ))
        );
        for missing in ["absent-size", "gone", "missing"] {
            assert_eq!(size_tree_for_selector(&status, missing)?, None);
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
            assert!(size_tree_for_selector(&status, "root").is_err());
            assert!(size_tree_for_selector(&status, "dep").is_err());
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
            size_tree_for_selector(data, "apt")?,
            Some((12 * 1024, vec![("libc6".into(), 4096)]))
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
            assert!(size_tree_for_selector(&status, "consumer").is_err());
            assert_eq!(
                size_tree_for_selector(&status, "good")?,
                Some((1024, vec![]))
            );
        }
        Ok(())
    }
}
