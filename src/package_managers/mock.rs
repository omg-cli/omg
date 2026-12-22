//! Mock package manager for isolated testing and CLI verification
//!
//! Enabled only when `OMG_TEST_MODE=1` is set.
//! Persists state to a JSON file in `OMG_DATA_DIR` to allow stateful tests across CLI runs.

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::core::{Package, PackageSource, paths};
use crate::package_managers::traits::PackageManager;
use crate::package_managers::types::{UpdateInfo, Version, parse_version, parse_version_or_zero};

// Keep a generous bound for test fixtures (e.g. >16 MiB inventory tests).
const MAX_MOCK_STATE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize, Default, Clone)]
struct MockState {
    installed: HashMap<String, String>,
    available: HashMap<String, String>,
}

impl MockState {
    fn pending_updates(&self, manager: &MockPackageManager) -> Vec<UpdateInfo> {
        let packages = manager.db.lock_packages();
        self.installed
            .iter()
            .filter_map(|(name, installed)| {
                let package = packages.get(name);
                let available = self
                    .available
                    .get(name)
                    .or_else(|| package.map(|p| &p.version))?;
                MockPackageManager::is_upgrade(manager.distro_name, available, installed).then(
                    || UpdateInfo {
                        architecture: None,
                        name: name.clone(),
                        old_version: installed.clone(),
                        new_version: available.clone(),
                        repo: package.map_or_else(|| "unknown".to_string(), |p| p.repo.clone()),
                    },
                )
            })
            .collect()
    }

    fn candidate(
        &self,
        manager: &MockPackageManager,
        name: &str,
        default: Option<&MockPackage>,
    ) -> Option<Package> {
        let version = self
            .available
            .get(name)
            .or_else(|| default.map(|p| &p.version))?;
        Some(Package {
            name: name.to_owned(),
            version: MockPackageManager::package_version(manager.distro_name, version),
            description: default.map(|p| p.description.clone()).unwrap_or_default(),
            source: PackageSource::Official,
            installed: self.installed.contains_key(name),
        })
    }
}

/// Mock package database
#[derive(Default, Clone)]
pub struct MockPackageDb {
    pub packages: Arc<Mutex<HashMap<String, MockPackage>>>,
}

#[derive(Clone, Debug)]
pub struct MockPackage {
    pub name: String,
    pub version: String,
    pub description: String,
    pub repo: String,
}

impl MockPackageDb {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_packages(&self) -> MutexGuard<'_, HashMap<String, MockPackage>> {
        self.packages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn add_package(&self, name: &str, version: &str, description: &str, repo: &str) {
        self.lock_packages().insert(
            name.to_string(),
            MockPackage {
                name: name.to_string(),
                version: version.to_string(),
                description: description.to_string(),
                repo: repo.to_string(),
            },
        );
    }

    pub fn arch_defaults() -> Self {
        let db = Self::new();
        db.add_package("pacman", "6.0.2", "Arch package manager", "core");
        db.add_package("firefox", "122.0", "Web browser", "extra");
        db.add_package("git", "2.43.0", "Version control", "extra");
        db
    }

    pub fn debian_defaults() -> Self {
        let db = Self::new();
        db.add_package("apt", "2.6.1", "Debian package manager", "main");
        db.add_package("firefox-esr", "115.6.0", "Web browser", "main");
        db.add_package("git", "2.39.2", "Version control", "main");
        db
    }

    pub fn fedora_defaults() -> Self {
        let db = Self::new();
        db.add_package("dnf", "4.18.0", "Fedora package manager", "fedora");
        db.add_package("firefox", "122.0", "Web browser", "fedora");
        db.add_package("git", "2.43.0", "Version control", "fedora");
        db.add_package("vim-enhanced", "9.0.2103", "Text editor", "fedora");
        db.add_package("rust", "1.75.0", "Rust programming language", "fedora");
        db
    }

    pub fn macos_defaults() -> Self {
        let db = Self::new();
        db.add_package("homebrew", "4.2.0", "Homebrew package manager", "homebrew");
        db.add_package("wget", "1.21.4", "Network downloader", "homebrew");
        db.add_package("git", "2.43.0", "Version control", "homebrew");
        db.add_package("node", "20.11.0", "JavaScript runtime", "homebrew");
        db.add_package("python@3.12", "3.12.1", "Python interpreter", "homebrew");
        db
    }
}

pub struct MockPackageManager {
    pub db: MockPackageDb,
    pub distro_name: &'static str,
    state_dir: Option<PathBuf>,
}

/// Return the persistent-state backend name used by a mock distro.
#[must_use]
pub fn backend_name_for_distro(distro: &str) -> &'static str {
    match distro {
        "arch" => "pacman",
        "debian" | "ubuntu" => "apt",
        "fedora" | "rhel" => "dnf",
        "macos" | "darwin" => "homebrew",
        _ => "mock",
    }
}

impl MockPackageManager {
    fn package_version(backend: &str, raw: &str) -> Version {
        #[cfg(not(feature = "fedora"))]
        let _ = backend;
        #[cfg(feature = "fedora")]
        if backend == "dnf" {
            return super::types::rpm_version(raw);
        }
        parse_version_or_zero(raw)
    }

    fn is_upgrade(backend: &str, available: &str, installed: &str) -> bool {
        if available == installed {
            return false;
        }
        #[cfg(all(
            feature = "arch",
            not(any(feature = "debian", feature = "debian-pure", feature = "fedora"))
        ))]
        let _ = backend;
        #[cfg(feature = "fedora")]
        if backend == "dnf" {
            return super::dnf::rpm::evr::compare_pair(available, installed).is_gt();
        }
        #[cfg(any(not(feature = "arch"), feature = "debian", feature = "debian-pure"))]
        if backend == "apt" {
            return super::types::compare_deb_versions(available, installed).is_gt();
        }
        matches!(
            (parse_version(available), parse_version(installed)),
            (Some(new), Some(old)) if new > old
        )
    }

    pub fn new(distro: &str) -> Self {
        // Root production paths deliberately ignore caller overrides. Mock
        // fixtures must never share that production state: the explicit debug
        // test adapter has its own directory, including in root-run containers.
        let state_dir = crate::core::paths::test_mode()
            .then(|| std::env::var_os("OMG_DATA_DIR").filter(|value| !value.is_empty()))
            .flatten()
            .map(PathBuf::from);
        Self::build(distro, state_dir)
    }

    /// Create a mock whose persistent state is isolated to `data_dir`.
    pub fn new_in(distro: &str, data_dir: impl AsRef<Path>) -> Self {
        Self::build(distro, Some(data_dir.as_ref().to_path_buf()))
    }

    fn build(distro: &str, state_dir: Option<PathBuf>) -> Self {
        let db = match distro {
            "arch" => MockPackageDb::arch_defaults(),
            "debian" | "ubuntu" => MockPackageDb::debian_defaults(),
            "fedora" | "rhel" => MockPackageDb::fedora_defaults(),
            "macos" | "darwin" => MockPackageDb::macos_defaults(),
            _ => MockPackageDb::new(),
        };
        Self {
            db,
            distro_name: backend_name_for_distro(distro),
            state_dir,
        }
    }

    pub fn arch() -> Self {
        Self::new("arch")
    }

    pub fn debian() -> Self {
        Self::new("debian")
    }

    pub fn fedora() -> Self {
        Self::new("fedora")
    }

    pub fn macos() -> Self {
        Self::new("macos")
    }

    pub fn set_installed_version(&self, name: &str, version: &str) -> Result<()> {
        let mut state = self.load_state()?;
        state
            .installed
            .insert(name.to_string(), version.to_string());
        // Seed a candidate for standalone fixtures without overwriting a
        // repository version configured before the installed inventory.
        state
            .available
            .entry(name.to_string())
            .or_insert_with(|| version.to_string());
        self.save_state(&state)?;
        Ok(())
    }

    pub fn set_available_version(&self, name: &str, version: &str) -> Result<()> {
        let mut state = self.load_state()?;
        state
            .available
            .insert(name.to_string(), version.to_string());
        self.save_state(&state)?;
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        let file_name = format!("mock_state_{}.json", self.distro_name);
        match &self.state_dir {
            Some(data_dir) => data_dir.join(file_name),
            None => paths::data_dir().join(file_name),
        }
    }

    fn read_state_file(path: &Path) -> Result<Option<String>> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to read mock state at {}", path.display()));
            }
        };
        let meta = file
            .metadata()
            .with_context(|| format!("failed to read mock state at {}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "failed to read mock state at {}: not a regular file",
            path.display()
        );
        let mut bytes = Vec::new();
        file.take(MAX_MOCK_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read mock state at {}", path.display()))?;
        anyhow::ensure!(
            bytes.len() <= MAX_MOCK_STATE_BYTES,
            "failed to read mock state at {}: exceeds {MAX_MOCK_STATE_BYTES} byte limit",
            path.display()
        );
        let data = String::from_utf8(bytes)
            .with_context(|| format!("failed to read mock state at {}", path.display()))?;
        Ok(Some(data))
    }

    fn load_state(&self) -> Result<MockState> {
        let path = self.state_path();
        let Some(data) = Self::read_state_file(&path)? else {
            return Ok(MockState::default());
        };

        let value: serde_json::Value = serde_json::from_str(&data)
            .with_context(|| format!("failed to parse mock state at {}", path.display()))?;

        if let Some(installed_values) = value.get("installed").and_then(|value| value.as_array()) {
            let installed = installed_values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(|name| (name.to_string(), "0".to_string()))
                        .ok_or_else(|| anyhow!("legacy mock state contains a non-string package"))
                })
                .collect::<Result<HashMap<_, _>>>()?;
            let available = value
                .get("available")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .context("failed to parse available packages in legacy mock state")?
                .unwrap_or_default();
            return Ok(MockState {
                installed,
                available,
            });
        }

        serde_json::from_value(value)
            .with_context(|| format!("invalid mock state schema at {}", path.display()))
    }

    fn save_state(&self, state: &MockState) -> Result<()> {
        let path = self.state_path();
        tracing::debug!("Mock saving state to {}", path.display());
        let data = serde_json::to_vec(state).context("failed to serialize mock state")?;
        crate::core::safe_ops::atomic_write_file_sync(path, data)
    }
}

impl PackageManager for MockPackageManager {
    fn name(&self) -> &'static str {
        self.distro_name
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query = query.to_lowercase();
        Box::pin(async move {
            let state = self.load_state()?;
            let pkgs = self.db.lock_packages();
            let mut results: Vec<Package> = pkgs
                .values()
                .filter(|p| {
                    p.name.to_lowercase().contains(&query)
                        || p.description.to_lowercase().contains(&query)
                })
                .filter_map(|p| state.candidate(self, &p.name, Some(p)))
                .chain(
                    state
                        .available
                        .keys()
                        .filter(|name| {
                            !pkgs.contains_key(*name) && name.to_lowercase().contains(&query)
                        })
                        .filter_map(|name| state.candidate(self, name, None)),
                )
                .collect();
            results.sort_unstable_by(|left, right| left.name.cmp(&right.name));
            Ok(results)
        })
    }

    fn install(
        &self,
        packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            let mut state = self.load_state()?;
            let pkgs = self.db.lock_packages();

            for pkg in packages {
                let version = state
                    .available
                    .get(&pkg)
                    .or_else(|| pkgs.get(&pkg).map(|p| &p.version))
                    .with_context(|| format!("Package {pkg} not found in any repository"))?;
                state.installed.insert(pkg, version.clone());
            }
            drop(pkgs);
            self.save_state(&state)?;
            Ok(())
        })
    }

    fn remove(&self, packages: &[String]) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            let mut state = self.load_state()?;
            for pkg in &packages {
                state.installed.remove(pkg);
            }
            self.save_state(&state)?;
            Ok(())
        })
    }

    fn update(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            let mut state = self.load_state()?;
            let updates = state.pending_updates(self);
            if !updates.is_empty() {
                for update in updates {
                    state.installed.insert(update.name, update.new_version);
                }
                self.save_state(&state)?;
            }
            Ok(())
        })
    }

    fn removal_plan<'a>(
        &'a self,
        packages: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::RemovalPackage>>> + Send + 'a>> {
        Box::pin(async move {
            let state = self.load_state()?;
            packages
                .iter()
                .map(|name| {
                    let version = state
                        .installed
                        .get(name)
                        .with_context(|| format!("Package '{name}' is not installed"))?;
                    Ok(super::types::RemovalPackage {
                        name: name.clone(),
                        version: version.clone(),
                    })
                })
                .collect()
        })
    }

    fn sync(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { Ok(()) })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            let state = self.load_state()?;
            let pkgs = self.db.lock_packages();
            Ok(state.candidate(self, &package, pkgs.get(&package)))
        })
    }

    fn list_installed(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            let state = self.load_state()?;
            let pkgs = self.db.lock_packages();
            Ok(state
                .installed
                .into_iter()
                .map(|(name, version)| Package {
                    description: pkgs
                        .get(&name)
                        .map_or_else(|| "Mock package".to_string(), |p| p.description.clone()),
                    name,
                    version: Self::package_version(self.distro_name, &version),
                    source: PackageSource::Official,
                    installed: true,
                })
                .collect())
        })
    }

    fn get_status(
        &self,
        _fast: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(usize, usize, usize, usize)>> + Send + '_>> {
        Box::pin(async move {
            let state = self.load_state()?;
            let total = state.installed.len();
            let updates = state.pending_updates(self);
            Ok((total, total, 0, updates.len()))
        })
    }

    fn list_explicit(&self) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + '_>> {
        Box::pin(async move {
            let state = self.load_state()?;
            Ok(state.installed.keys().cloned().collect())
        })
    }

    fn list_updates(&self) -> Pin<Box<dyn Future<Output = Result<Vec<UpdateInfo>>> + Send + '_>> {
        Box::pin(async move { Ok(self.load_state()?.pending_updates(self)) })
    }

    fn is_installed(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            let state = self.load_state()?;
            Ok(state.installed.contains_key(&package))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn backend_names_match_persistent_state_contract() {
        for (distro, backend) in [
            ("arch", "pacman"),
            ("debian", "apt"),
            ("ubuntu", "apt"),
            ("fedora", "dnf"),
            ("rhel", "dnf"),
            ("macos", "homebrew"),
            ("darwin", "homebrew"),
            ("unknown", "mock"),
        ] {
            assert_eq!(backend_name_for_distro(distro), backend);
            assert_eq!(MockPackageManager::new(distro).distro_name, backend);
        }
    }

    #[test]
    fn test_mock_persistence() -> Result<()> {
        let dir = tempdir()?;
        let pm1 = MockPackageManager::new_in("arch", dir.path());
        pm1.db
            .add_package("test-pkg", "1.0.0", "Test package", "extra");
        futures::executor::block_on(pm1.install(&["test-pkg".to_string()]))?;

        let pm2 = MockPackageManager::new_in("arch", dir.path());
        let installed = futures::executor::block_on(pm2.list_explicit())?;
        assert!(installed.iter().any(|package| package == "test-pkg"));
        let packages = futures::executor::block_on(pm2.list_installed())?;
        let rows: Vec<_> = packages
            .iter()
            .map(|package| {
                (
                    package.name.as_str(),
                    package.version.to_string(),
                    package.installed,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("test-pkg", "1.0.0".to_string(), true)],
            "a reopened mock must preserve the installed package version"
        );
        Ok(())
    }

    #[test]
    fn mock_search_and_status_are_case_insensitive_and_consistent() -> Result<()> {
        let dir = tempdir()?;
        let package_manager = MockPackageManager::new_in("arch", dir.path());
        package_manager
            .db
            .add_package("UpperCase", "1.0.0", "Example package", "extra");
        package_manager.set_installed_version("UpperCase", "1.0.0")?;
        package_manager.set_available_version("UpperCase", "2.0.0")?;

        let search = futures::executor::block_on(package_manager.search("uppercase"))?;
        assert_eq!(search.len(), 1);
        let rows: Vec<_> = search
            .iter()
            .map(|package| {
                (
                    package.name.as_str(),
                    package.description.as_str(),
                    package.installed,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("UpperCase", "Example package", true)],
            "case-insensitive search must preserve the installed package identity"
        );
        let status = futures::executor::block_on(package_manager.get_status(false))?;
        assert_eq!(status.3, 1, "status must expose the pending mock update");
        Ok(())
    }

    #[test]
    fn available_version_overrides_the_default_across_operations() -> Result<()> {
        let dir = tempdir()?;
        let manager = MockPackageManager::new_in("arch", dir.path());
        manager.set_available_version("git", "9.0")?;
        let search = futures::executor::block_on(manager.search("git"))?;
        assert_eq!(search.len(), 1);
        assert_eq!(search[0].version.to_string(), "9.0");
        let info = futures::executor::block_on(manager.info("git"))?.context("git")?;
        assert_eq!(info.version.to_string(), "9.0");
        assert_eq!(info.description, "Version control");
        futures::executor::block_on(manager.install(&["git".to_string()]))?;
        let installed = futures::executor::block_on(manager.list_installed())?;
        assert_eq!(installed[0].version.to_string(), "9.0");
        Ok(())
    }

    #[test]
    fn available_only_packages_are_searchable_and_have_info() -> Result<()> {
        let dir = tempdir()?;
        let package_manager = MockPackageManager::new_in("arch", dir.path());
        package_manager.set_available_version("fixture-only", "2.4.0")?;

        let search = futures::executor::block_on(package_manager.search("fixture"))?;
        assert_eq!(search.len(), 1);
        assert_eq!(search[0].name, "fixture-only");
        assert_eq!(search[0].version.to_string(), "2.4.0");

        let info = futures::executor::block_on(package_manager.info("fixture-only"))?
            .expect("available-only package info");
        assert_eq!(info.version.to_string(), "2.4.0");
        assert!(!info.installed);
        Ok(())
    }

    #[test]
    fn mock_updates_compare_numeric_version_components() -> Result<()> {
        let dir = tempdir()?;
        let package_manager = MockPackageManager::new_in("debian", dir.path());
        package_manager
            .db
            .add_package("example", "0.10", "Example package", "main");
        package_manager.set_installed_version("example", "0.9")?;
        package_manager.set_available_version("example", "0.10")?;

        let updates = futures::executor::block_on(package_manager.list_updates())?;
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].old_version, "0.9");
        assert_eq!(updates[0].new_version, "0.10");
        let rows: Vec<_> = updates
            .iter()
            .map(|update| {
                (
                    update.name.as_str(),
                    update.old_version.as_str(),
                    update.new_version.as_str(),
                    update.repo.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("example", "0.9", "0.10", "main")],
            "pending updates must preserve the package and repository identity"
        );
        Ok(())
    }

    #[test]
    fn installed_fixture_preserves_an_existing_repository_version() -> Result<()> {
        let dir = tempdir()?;
        let manager = MockPackageManager::new_in("debian", dir.path());
        manager.set_available_version("fixture", "2.0")?;
        manager.set_installed_version("fixture", "1.0")?;

        let reopened = MockPackageManager::new_in("debian", dir.path());
        let updates = futures::executor::block_on(reopened.list_updates())?;
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].name, "fixture");
        assert_eq!(updates[0].old_version, "1.0");
        assert_eq!(updates[0].new_version, "2.0");
        let other = MockPackageManager::new_in("arch", dir.path());
        assert!(futures::executor::block_on(other.info("fixture"))?.is_none());
        Ok(())
    }

    #[cfg(feature = "fedora")]
    #[test]
    fn fedora_mock_keeps_rpm_releases_during_updates() -> Result<()> {
        let dir = tempdir()?;
        let manager = MockPackageManager::new_in("fedora", dir.path());
        manager.set_installed_version("git", "1.0-9.fc44")?;
        manager.set_available_version("git", "1.0-10.fc44")?;
        assert_eq!(futures::executor::block_on(manager.get_status(false))?.3, 1);
        futures::executor::block_on(manager.update())?;
        let installed = futures::executor::block_on(manager.list_installed())?;
        assert_eq!(installed[0].version.to_string(), "1.0-10.fc44");
        Ok(())
    }

    #[test]
    fn mock_updates_follow_repository_changes_without_an_override() -> Result<()> {
        let dir = tempdir()?;
        let manager = MockPackageManager::new_in("arch", dir.path());
        futures::executor::block_on(manager.install(&["git".to_string()]))?;
        manager
            .db
            .add_package("git", "3.0", "Version control", "extra");
        assert_eq!(futures::executor::block_on(manager.get_status(false))?.3, 1);
        let updates = futures::executor::block_on(manager.list_updates())?;
        assert_eq!(updates[0].new_version, "3.0");
        futures::executor::block_on(manager.update())?;
        let installed = futures::executor::block_on(manager.list_installed())?;
        assert_eq!(installed[0].version.to_string(), "3.0");
        assert!(futures::executor::block_on(manager.list_updates())?.is_empty());
        Ok(())
    }

    #[test]
    fn legacy_mock_state_preserves_installed_and_available_inventory() -> Result<()> {
        let directory = tempdir()?;
        let package_manager = MockPackageManager::new_in("debian", directory.path());
        let state = br#"{"installed":["fixture"],"available":{"fixture":"2.0.0"}}"#;
        fs::write(directory.path().join("mock_state_apt.json"), state)?;

        let updates = futures::executor::block_on(package_manager.list_updates())?;
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].name, "fixture");
        assert_eq!(updates[0].old_version, "0");
        assert_eq!(updates[0].new_version, "2.0.0");

        let installed = futures::executor::block_on(package_manager.list_installed())?;
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].name, "fixture");
        assert_eq!(installed[0].version.to_string(), "0");
        Ok(())
    }

    #[test]
    fn malformed_mock_state_is_reported() -> Result<()> {
        let dir = tempdir()?;
        fs::write(dir.path().join("mock_state_pacman.json"), b"not json")?;
        let package_manager = MockPackageManager::new_in("arch", dir.path());

        let Err(error) = futures::executor::block_on(package_manager.search("git")) else {
            anyhow::bail!("malformed persisted state must not be discarded");
        };

        assert!(error.to_string().contains("failed to parse mock state"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_mock_state_is_rejected() -> Result<()> {
        let dir = tempdir()?;
        let target = dir.path().join("target.json");
        fs::write(&target, br#"{"installed":{},"available":{}}"#)?;
        std::os::unix::fs::symlink(&target, dir.path().join("mock_state_pacman.json"))?;
        let package_manager = MockPackageManager::new_in("arch", dir.path());

        let error = futures::executor::block_on(package_manager.search("git"))
            .expect_err("symlinked mock state must be rejected");
        assert!(error.to_string().contains("failed to read mock state"));
        Ok(())
    }

    #[test]
    fn non_regular_oversized_and_noop_update_paths_are_handled() -> Result<()> {
        let dir = tempdir()?;
        let state_path = dir.path().join("mock_state_pacman.json");
        let package_manager = MockPackageManager::new_in("arch", dir.path());

        futures::executor::block_on(package_manager.update())?;

        fs::create_dir(&state_path)?;
        let dir_error = futures::executor::block_on(package_manager.search("git"))
            .expect_err("directory mock state must be rejected");
        assert!(dir_error.to_string().contains("not a regular file"));
        fs::remove_dir(&state_path)?;

        fs::write(&state_path, vec![b' '; MAX_MOCK_STATE_BYTES + 1])?;
        let size_error = futures::executor::block_on(package_manager.search("git"))
            .expect_err("oversized mock state must be rejected");
        assert!(size_error.to_string().contains("byte limit"));
        Ok(())
    }
}
