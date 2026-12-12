//! Decode just the installed fields used by the two whole-system reports.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::super::rpm::{HeaderFields, rpm_tags};
use super::{DnfPackageManager, SbomPackage, installed_identity};

// Bound projected data even for a database that contains many small records.
// Large file lists inside the original headers do not count as report data.
struct Budget {
    started: Instant,
    remaining: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            remaining: 64 * 1024 * 1024,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        anyhow::ensure!(
            self.started.elapsed() < Duration::from_mins(1),
            "RPM report exceeded its deadline"
        );
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .context("RPM report exceeds 64 MiB")?;
        Ok(())
    }
}

pub(super) fn sbom(path: &Path) -> Result<Vec<SbomPackage>> {
    let mut budget = Budget::new();
    let connection = DnfPackageManager::open_rpm_sqlite(path)?;
    DnfPackageManager::read_header_rows(&connection, |blob| {
        let tags = DnfPackageManager::parse_selected_header(blob, HeaderFields::Sbom)?;
        // Account for quotes, separators, epoch and shell escaping as in -qa.
        let mut bytes = 19 + 10;
        for field in [
            rpm_tags::NAME,
            rpm_tags::ARCH,
            rpm_tags::VERSION,
            rpm_tags::RELEASE,
            rpm_tags::VENDOR,
            rpm_tags::LICENSE,
        ] {
            if let Some(value) = tags.get(&field) {
                bytes += value.len() + 3 * memchr::memchr_iter(b'\'', value).count();
            }
        }
        budget.charge(bytes)?;
        let Some(mut package) = installed_identity(DnfPackageManager::package_from_tags(&tags)?)?
        else {
            return Ok(None);
        };
        let text = |tag| -> Result<Option<String>> {
            let value = tags.get(&tag).copied().unwrap_or_default();
            let value = std::str::from_utf8(value).context("RPM report metadata is not UTF-8")?;
            Ok((!value.trim().is_empty()).then(|| value.to_owned()))
        };
        package.licenses.extend(text(rpm_tags::LICENSE)?);
        Ok(Some(SbomPackage {
            package,
            rpm_vendor: text(rpm_tags::VENDOR)?,
        }))
    })
}

// libsolv prefers a nonzero LONGSIZE, then the legacy unsigned SIZE.
fn installed_bytes(tags: &HashMap<u32, &[u8]>) -> Result<i64> {
    if let Some(&bytes) = tags.get(&rpm_tags::LONGSIZE) {
        let size = u64::from_be_bytes(bytes.try_into()?);
        if size != 0 {
            return i64::try_from(size).context("RPM installed size exceeds i64");
        }
        if !tags.contains_key(&rpm_tags::SIZE) {
            return Ok(0);
        }
    }
    let bytes = tags
        .get(&rpm_tags::SIZE)
        .copied()
        .context("Missing installed RPM size")?;
    Ok(i64::from(u32::from_be_bytes(bytes.try_into()?)))
}

pub(super) fn sizes(path: &Path) -> Result<Vec<(String, i64)>> {
    let mut budget = Budget::new();
    let connection = DnfPackageManager::open_rpm_sqlite(path)?;
    DnfPackageManager::read_header_rows(&connection, |blob| {
        let tags = DnfPackageManager::parse_selected_header(blob, HeaderFields::Size)?;
        let package = DnfPackageManager::package_from_tags(&tags)?;
        if package.name == "gpg-pubkey" {
            anyhow::ensure!(
                package.architecture.is_empty(),
                "DNF must resolve packages named gpg-pubkey"
            );
            return Ok(None);
        }
        DnfPackageManager::validate_versioned_fields(&[
            &package.name,
            &package.version,
            &package.release,
            &package.architecture,
        ])?;
        let identity = package.full_nevra();
        let bytes = installed_bytes(&tags)?;
        // Allow the tab, newline and up to 19 decimal digits.
        budget.charge(identity.len() + 21)?;
        Ok(Some((identity, bytes)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_sizes_prefer_long_values_and_never_wrap() -> Result<()> {
        let mut fields = HashMap::new();
        let legacy = u32::MAX.to_be_bytes();
        let long = (u64::from(u32::MAX) + 19).to_be_bytes();
        let zero = 0_u64.to_be_bytes();
        let overflow = u64::MAX.to_be_bytes();
        assert!(installed_bytes(&fields).is_err());
        fields.insert(rpm_tags::SIZE, legacy.as_slice());
        assert_eq!(installed_bytes(&fields)?, i64::from(u32::MAX));
        fields.insert(rpm_tags::LONGSIZE, &zero);
        assert_eq!(installed_bytes(&fields)?, i64::from(u32::MAX));
        fields.insert(rpm_tags::LONGSIZE, &long);
        assert_eq!(installed_bytes(&fields)?, i64::from(u32::MAX) + 19);
        fields.insert(rpm_tags::LONGSIZE, &overflow);
        assert!(installed_bytes(&fields).is_err());
        Ok(())
    }
}
