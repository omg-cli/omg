//! Read-only APT queries over a single cache held under the backend lock.

use anyhow::Result;
use rust_apt::{Cache, Package};

use super::{LocalPackage, map_local_package, open_cache, open_cache_inner};

// Cache::packages(default) collects every non-virtual package into a Vec
// before yielding the first one. Keep its order and virtual-package filter
// while letting each package handle drop as soon as it has been visited.
fn real_packages(cache: &Cache) -> impl Iterator<Item = Package<'_>> {
    cache.iter().filter(Package::has_versions)
}

/// Installed packages from the APT cache (`rust-apt` FFI path).
pub fn list_installed_fast() -> Result<Vec<LocalPackage>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut packages = Vec::with_capacity(512);

    for pkg in real_packages(&cache) {
        if pkg.is_installed() {
            packages.push(map_local_package(&pkg));
        }
    }

    Ok(packages)
}

/// Explicitly installed (non-auto) packages, sorted alphabetically.
pub fn list_explicit() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    let mut explicit = Vec::with_capacity(256);

    for pkg in real_packages(&cache) {
        if pkg.is_installed() && !pkg.is_auto_installed() {
            explicit.push(pkg.fullname(true));
        }
    }

    explicit.sort();
    Ok(explicit)
}

/// All available package names across configured repositories, sorted and
/// deduplicated.
pub fn list_all_package_names() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut names = Vec::with_capacity(4096);

    for pkg in real_packages(&cache) {
        names.push(pkg.name().to_string());
    }

    names.sort();
    names.dedup();
    Ok(names)
}

/// Upgradable packages as `(name, installed_version, candidate_version)`.
pub fn list_updates() -> Result<Vec<(String, String, String)>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut updates = Vec::with_capacity(64);

    for pkg in real_packages(&cache) {
        if pkg.is_upgradable() {
            let name = pkg.name().to_string();
            let old_version = pkg
                .installed()
                .map(|v| v.version().to_string())
                .unwrap_or_default();
            let new_version = pkg
                .candidate()
                .map(|v| v.version().to_string())
                .unwrap_or_default();
            updates.push((name, old_version, new_version));
        }
    }

    Ok(updates)
}

/// Return installed, explicitly installed, orphaned and upgradable counts.
pub fn get_system_status() -> Result<(usize, usize, usize, usize)> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    Ok(status_counts(&cache))
}

fn status_counts(cache: &Cache) -> (usize, usize, usize, usize) {
    let (mut installed, mut explicit, mut orphans, mut updates) = (0, 0, 0, 0);

    for pkg in real_packages(cache) {
        if pkg.is_installed() {
            installed += 1;
            explicit += usize::from(!pkg.is_auto_installed());
            updates += usize::from(pkg.is_upgradable());
        } else if !pkg.marked_install() {
            // Only installed packages can upgrade. APT also considers a
            // marked install when checking for auto-removable packages.
            continue;
        }
        orphans += usize::from(pkg.is_auto_removable());
    }

    (installed, explicit, orphans, updates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_apt::cache::PackageSort;

    #[test]
    fn streaming_preserves_default_package_order_and_all_status_counts() -> Result<()> {
        let (_guard, cache) = open_cache_inner(&[], false)?;
        let mut expected = (0, 0, 0, 0);
        let mut actual = real_packages(&cache);
        for pkg in cache.packages(&PackageSort::default()) {
            let next = actual.next().expect("missing package in streamed cache");
            assert_eq!(next.fullname(false), pkg.fullname(false));
            if pkg.is_installed() {
                expected.0 += 1;
                expected.1 += usize::from(!pkg.is_auto_installed());
            }
            expected.2 += usize::from(pkg.is_auto_removable());
            expected.3 += usize::from(pkg.is_upgradable());
        }
        assert!(actual.next().is_none());
        assert!(expected.0 > 0);
        assert_eq!(status_counts(&cache), expected);
        Ok(())
    }
}
