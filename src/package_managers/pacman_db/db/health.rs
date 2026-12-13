//! Validate a stable local package snapshot and cross-check it with libalpm.
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::dependencies::{unsatisfied_dependencies, validate_health_relations};
use super::identity::health_identity;
use super::local::parse_local_desc_content;
use super::{LocalDbPackage, MAX_DESC_BYTES, UnsatisfiedDependency};

/// Resolve dependencies from one validated package snapshot.
pub(crate) fn check_local_db_health(path: &Path) -> Result<(usize, Vec<UnsatisfiedDependency>)> {
    let snapshot = LocalHealthSnapshot::capture(path)?;
    validate_health_relations(&snapshot.packages)?;
    let missing = unsatisfied_dependencies(&snapshot.packages);
    snapshot.revalidate(path)?;
    Ok((snapshot.packages.len(), missing))
}

/// Offline health results from the validated Rust snapshot and native ALPM.
/// No sync databases, transactions, package hooks or external manager are used.
pub(crate) struct NativeLocalDbHealth {
    pub packages: usize,
    pub missing: Vec<UnsatisfiedDependency>,
    pub native: Result<()>,
}

pub(crate) async fn check_native_local_db_health(path: &Path) -> Result<NativeLocalDbHealth> {
    anyhow::ensure!(
        path.is_absolute(),
        "ALPM local database path must be absolute"
    );
    anyhow::ensure!(
        path.file_name() == Some(std::ffi::OsStr::new("local")),
        "Native ALPM check requires a local directory under its database path"
    );
    let snapshot = LocalHealthSnapshot::capture(path)?;
    validate_health_relations(&snapshot.packages)?;
    let missing = unsatisfied_dependencies(&snapshot.packages);
    let result = inspect_native_local_database(path, &snapshot);
    snapshot.revalidate(path)?;
    Ok(NativeLocalDbHealth {
        packages: snapshot.packages.len(),
        missing,
        native: result,
    })
}

pub(super) fn inspect_native_local_database(
    path: &Path,
    snapshot: &LocalHealthSnapshot,
) -> Result<()> {
    let database = path.parent().context("ALPM local database has no parent")?;
    let handle = crate::package_managers::alpm_ops::open_alpm_at(Path::new("/"), database)?;
    handle
        .localdb()
        .is_valid()
        .context("Invalid native local database")?;
    let packages = handle.localdb().pkgs();
    anyhow::ensure!(
        packages.len() == snapshot.packages.len(),
        "Native local database inventory is incomplete"
    );
    for package in packages {
        let observed = snapshot
            .packages
            .get(package.name())
            .context("Native local database inventory differs from the validated snapshot")?;
        // Rust ALPM omits the implied zero epoch, which libalpm can still report.
        let native_version = package.version().as_str();
        let native_version = native_version.strip_prefix("0:").unwrap_or(native_version);
        anyhow::ensure!(
            native_version == observed.version.to_string(),
            "Native local database version differs for {}",
            package.name()
        );
    }
    let empty = std::iter::empty::<&alpm::Pkg>();
    let missing = handle.check_deps(empty.clone(), empty, packages.iter(), false);
    if let Some(dependency) = missing.iter().next() {
        anyhow::bail!(
            "Installed package {} requires {}",
            crate::cli::style::sanitize_terminal_text(dependency.target()),
            crate::cli::style::sanitize_terminal_text(&dependency.depend().to_string())
        );
    }
    let conflicts = handle.check_conflicts(packages.iter());
    if let Some(conflict) = conflicts.iter().next() {
        anyhow::bail!(
            "Installed package conflict: {} and {} ({})",
            crate::cli::style::sanitize_terminal_text(conflict.package1().name()),
            crate::cli::style::sanitize_terminal_text(conflict.package2().name()),
            crate::cli::style::sanitize_terminal_text(&conflict.reason().to_string())
        );
    }
    let mut owners = HashMap::new();
    for package in packages {
        for file in package.files().files() {
            let name = file.name();
            if name.ends_with(b"/") {
                continue;
            }
            if let Some(previous) = owners.insert(name, package.name()) {
                anyhow::ensure!(
                    previous == package.name(),
                    "Duplicate installed file ownership: {} and {} own {}",
                    crate::cli::style::sanitize_terminal_text(previous),
                    crate::cli::style::sanitize_terminal_text(package.name()),
                    crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(name))
                );
            }
        }
    }
    Ok(())
}

pub(super) struct LocalHealthSnapshot {
    pub(super) packages: HashMap<String, LocalDbPackage>,
    fingerprints: std::collections::BTreeMap<PathBuf, Vec<u8>>,
}

fn health_file(path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let before = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        before.is_file(),
        "Local package file must be regular: {}",
        path.display()
    );
    anyhow::ensure!(
        before.len() <= MAX_DESC_BYTES,
        "Local package file exceeds size limit: {}",
        path.display()
    );
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open local package file {}", path.display()))?;
    let identity = health_identity(&before);
    anyhow::ensure!(
        identity == health_identity(&file.metadata()?),
        "Local package file changed: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    (&file).take(MAX_DESC_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_DESC_BYTES,
        "Local package file exceeds size limit: {}",
        path.display()
    );
    anyhow::ensure!(
        identity == health_identity(&file.metadata()?)
            && identity == health_identity(&fs::symlink_metadata(path)?),
        "Local package file changed: {}",
        path.display()
    );
    let mut fingerprint = identity;
    fingerprint.extend_from_slice(&Sha256::digest(&bytes));
    Ok((bytes, fingerprint))
}

impl LocalHealthSnapshot {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        let mut packages = HashMap::new();
        let fingerprints = Self::observe(path, Some(&mut packages))?;
        Ok(Self {
            packages,
            fingerprints,
        })
    }

    pub(super) fn revalidate(&self, path: &Path) -> Result<()> {
        anyhow::ensure!(
            self.fingerprints == Self::observe(path, None)?,
            "Local package database changed during health inspection"
        );
        Ok(())
    }

    /// Revalidation checks identities and bytes, without another tolerant parse.
    fn observe(
        path: &Path,
        mut packages: Option<&mut HashMap<String, LocalDbPackage>>,
    ) -> Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
        let root = fs::symlink_metadata(path).with_context(|| {
            format!(
                "Failed to observe local package database {}",
                path.display()
            )
        })?;
        anyhow::ensure!(
            root.is_dir(),
            "Local package database must be a nonsymlink directory"
        );
        let root_identity = health_identity(&root);
        let mut fingerprints = std::collections::BTreeMap::new();
        fingerprints.insert(PathBuf::new(), root_identity.clone());
        let mut directories = 0;
        let mut entries = 0;
        for entry in fs::read_dir(path)
            .with_context(|| format!("Failed to read local package database {}", path.display()))?
        {
            let entry = entry.context("Failed to enumerate local package database")?;
            entries += 1;
            anyhow::ensure!(
                entries <= 20_000,
                "Local package database has too many entries"
            );
            let relative = PathBuf::from(entry.file_name());
            let metadata = fs::symlink_metadata(entry.path())?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "Local package entry must not be a symlink"
            );
            let identity = health_identity(&metadata);
            fingerprints.insert(relative.clone(), identity.clone());
            if !metadata.is_dir() {
                continue;
            }
            directories += 1;
            for required in ["desc", "files"] {
                let file_path = entry.path().join(required);
                let (bytes, fingerprint) = health_file(&file_path).with_context(|| {
                    format!(
                        "Invalid local package entry {} {required}",
                        entry.path().display()
                    )
                })?;
                if required == "desc"
                    && let Some(ref mut packages) = packages
                {
                    let content =
                        std::str::from_utf8(&bytes).context("Local package desc is not UTF-8")?;
                    let package = parse_local_desc_content(content)?;
                    anyhow::ensure!(!package.name.is_empty(), "Local package entry has no name");
                    let name = package.name.clone();
                    anyhow::ensure!(
                        packages.insert(name.clone(), package).is_none(),
                        "Duplicate local package name {name}"
                    );
                }
                fingerprints.insert(relative.join(required), fingerprint);
            }
            anyhow::ensure!(
                identity == health_identity(&fs::symlink_metadata(entry.path())?),
                "Local package directory changed during health inspection"
            );
        }
        anyhow::ensure!(directories > 0, "Local package database is empty");
        anyhow::ensure!(
            root_identity == health_identity(&fs::symlink_metadata(path)?),
            "Local package database changed during health inspection"
        );
        Ok(fingerprints)
    }
}
