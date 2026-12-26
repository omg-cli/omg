//! Package manager backends for system packages
//!
//! ## Feature Flags for Debian Support
//!
//! - `debian`: Adds rust-apt FFI for all operations (requires libapt-pkg-dev)

use std::sync::Arc;

#[cfg(feature = "arch")]
pub mod alpm_direct;
#[cfg(feature = "arch")]
pub mod alpm_ops;
#[cfg(feature = "arch")]
pub mod alpm_worker;
#[cfg(feature = "debian")]
pub mod apt;
#[cfg(feature = "arch")]
pub mod arch;
#[cfg(feature = "arch")]
pub(crate) mod arch_advisory;
#[cfg(feature = "arch")]
#[doc(hidden)]
pub mod arch_install;
#[cfg(feature = "arch")]
pub mod aur;
#[cfg(feature = "arch")]
pub mod aur_deps;
#[cfg(feature = "arch")]
mod aur_index;
#[cfg(all(test, feature = "arch"))]
pub(crate) use aur_index::{AurIndex as TestAurIndex, build_index as build_test_aur_index};
#[cfg(feature = "arch")]
pub mod aur_metadata;
#[cfg(feature = "arch")]
pub mod aur_sources;
#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub mod debian_db;
#[cfg(feature = "debian-pure")]
pub mod debian_pure;
#[cfg(feature = "fedora")]
pub mod dnf;
#[cfg(feature = "fedora")]
mod dnf_advisory;
// macOS Homebrew support - can be enabled via feature or auto-detected on macOS
#[cfg(any(feature = "macos", target_os = "macos"))]
pub mod homebrew;
/// Mock backend used only when the explicit `OMG_TEST_MODE` runtime switch is set.
pub mod mock;
#[cfg(feature = "arch")]
pub mod pacman_db;
#[cfg(feature = "arch")]
pub mod parallel_sync;
#[cfg(feature = "arch")]
pub mod pkgbuild;
mod traits;
pub mod types;

pub(crate) use types::VersionDisplay;
pub use types::{parse_version, parse_version_or_zero, zero_version};

static LIVE_RUNTIME: std::sync::LazyLock<Result<tokio::runtime::Runtime, String>> =
    std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("omg-pkg-rt")
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
    });

fn live_runtime_from(
    runtime: &Result<tokio::runtime::Runtime, String>,
) -> anyhow::Result<&tokio::runtime::Runtime> {
    runtime
        .as_ref()
        .map_err(|error| anyhow::anyhow!("Failed to initialize package backend runtime: {error}"))
}

/// Synchronous CLI readers still need Tokio when a selected backend performs
/// async subprocess or blocking-worker work. Reuse a shared runtime so repeated
/// calls do not spawn a fresh OS thread and reactor every time; only hop to a
/// scoped OS thread when already inside an active Tokio runtime.
fn block_on_live<T: Send>(
    future: impl std::future::Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<T> {
    let runtime = live_runtime_from(&LIVE_RUNTIME)?;
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || runtime.block_on(future))?
                .join()
                .map_err(|_| anyhow::anyhow!("Package backend worker panicked"))?
        })
    } else {
        runtime.block_on(future)
    }
}

/// Open a path without following a final symlink or blocking on FIFOs, verify
/// it is a regular file (plus any caller-supplied metadata predicate), and
/// read at most `max_bytes` bytes. Returns `Ok(None)` on `NotFound` or when
/// `accept_metadata` returns `Ok(false)`.
pub(crate) fn read_regular_file_bounded_sync_if<F>(
    path: &std::path::Path,
    max_bytes: usize,
    accept_metadata: F,
) -> anyhow::Result<Option<(Vec<u8>, std::fs::Metadata)>>
where
    F: FnOnce(&std::fs::Metadata) -> anyhow::Result<bool>,
{
    use anyhow::Context as _;
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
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
            return Err(error).with_context(|| format!("Failed to open {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    if !accept_metadata(&metadata)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() <= max_bytes,
        "{} exceeds {max_bytes} byte limit",
        path.display()
    );
    Ok(Some((bytes, metadata)))
}

pub(crate) fn read_regular_file_bounded_sync(
    path: &std::path::Path,
    max_bytes: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(read_regular_file_bounded_sync_if(path, max_bytes, |_| Ok(true))?.map(|(bytes, _)| bytes))
}

#[cfg(any(feature = "macos", target_os = "macos"))]
pub(crate) async fn read_regular_file_bounded_async(
    path: std::path::PathBuf,
    max_bytes: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    use anyhow::Context as _;
    tokio::task::spawn_blocking(move || read_regular_file_bounded_sync(&path, max_bytes))
        .await
        .context("Bounded regular file reader task failed")?
}

macro_rules! dispatch_feature {
    ($cfg:meta, $body:expr, $msg:expr $(, $($arg:tt)*)?) => {{
        #[cfg($cfg)]
        {
            $body
        }
        #[cfg(not($cfg))]
        {
            anyhow::bail!($msg $(, $($arg)*)?)
        }
    }};
}

fn run_manager_future<T: Send>(
    backend: Backend,
    future: impl std::future::Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<T> {
    if backend == Backend::Mock {
        futures::executor::block_on(future)
    } else {
        block_on_live(future)
    }
}

const fn fallback_install_reason(backend: Backend) -> &'static str {
    if matches!(backend, Backend::Mock) {
        "explicit"
    } else {
        "unknown"
    }
}

const fn source_repo_name(source: crate::core::PackageSource) -> &'static str {
    match source {
        crate::core::PackageSource::Official => "official",
        crate::core::PackageSource::Aur => "aur",
    }
}

fn package_to_sync_package(pkg: crate::core::Package) -> SyncPackage {
    SyncPackage {
        name: pkg.name,
        version: pkg.version,
        description: pkg.description,
        repo: source_repo_name(pkg.source).to_string(),
        download_size: 0,
        installed: pkg.installed,
    }
}

pub fn search_sync(query: &str) -> anyhow::Result<Vec<SyncPackage>> {
    search_sync_for(resolve_backend()?, query)
}

fn search_sync_for(backend: Backend, query: &str) -> anyhow::Result<Vec<SyncPackage>> {
    match backend {
        Backend::Mock | Backend::Fedora | Backend::MacOS => {
            let manager = manager_for(backend)?;
            let results = run_manager_future(backend, manager.search(query))?;
            Ok(results.into_iter().map(package_to_sync_package).collect())
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            apt::search_sync(query),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::search_sync(query),
            "Arch package backend is not enabled in this build"
        ),
    }
}

pub fn list_explicit_fast() -> anyhow::Result<Vec<String>> {
    list_explicit_fast_for(resolve_backend()?)
}

fn list_explicit_fast_for(backend: Backend) -> anyhow::Result<Vec<String>> {
    match backend {
        Backend::Mock | Backend::Fedora | Backend::MacOS => {
            let manager = manager_for(backend)?;
            run_manager_future(backend, manager.list_explicit())
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            debian_db::list_explicit_fast(),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::list_explicit_fast(),
            "Arch package backend is not enabled in this build"
        ),
    }
}

#[cfg(feature = "debian")]
fn local_packages_from_debian_db() -> anyhow::Result<Vec<LocalPackage>> {
    Ok(debian_db::list_installed_fast()?
        .into_iter()
        .map(|entry| {
            let reason = if entry.is_explicit {
                "explicit"
            } else {
                "dependency"
            };
            let pkg = entry.into_package();
            LocalPackage {
                name: pkg.name,
                version: pkg.version,
                description: pkg.description,
                install_size: 0,
                reason,
                licenses: Vec::new(),
            }
        })
        .collect())
}

pub fn list_installed_fast() -> anyhow::Result<Vec<LocalPackage>> {
    list_installed_fast_for(resolve_backend()?)
}

fn list_installed_fast_for(backend: Backend) -> anyhow::Result<Vec<LocalPackage>> {
    match backend {
        Backend::Mock | Backend::Fedora | Backend::MacOS => {
            let manager = manager_for(backend)?;
            let packages = run_manager_future(backend, manager.list_installed())?;
            let reason = fallback_install_reason(backend);
            Ok(packages
                .into_iter()
                .map(|package| LocalPackage {
                    name: package.name,
                    version: package.version,
                    description: package.description,
                    install_size: 0,
                    reason,
                    licenses: Vec::new(),
                })
                .collect())
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            local_packages_from_debian_db(),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::list_installed_fast(),
            "Arch package backend is not enabled in this build"
        ),
    }
}

pub fn is_installed_fast(name: &str) -> anyhow::Result<bool> {
    is_installed_fast_for(resolve_backend()?, name)
}

fn is_installed_fast_for(backend: Backend, name: &str) -> anyhow::Result<bool> {
    match backend {
        Backend::Mock | Backend::MacOS => {
            let manager = manager_for(backend)?;
            run_manager_future(backend, manager.is_installed(name))
        }
        Backend::Fedora => dispatch_feature!(
            feature = "fedora",
            dnf::DnfPackageManager::new().is_installed_fast(name),
            "Fedora package backend is not enabled to query {name}"
        ),
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            debian_db::is_installed_fast(name),
            "Debian live APT backend is not enabled to query {name}"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::is_installed_fast(name),
            "Arch package backend is not enabled to query {name}"
        ),
    }
}

pub fn get_package_info(name: &str) -> anyhow::Result<Option<types::PackageInfo>> {
    get_package_info_for(resolve_backend()?, name)
}

fn get_package_info_for(
    backend: Backend,
    name: &str,
) -> anyhow::Result<Option<types::PackageInfo>> {
    match backend {
        Backend::Mock | Backend::Fedora | Backend::MacOS => {
            let manager = manager_for(backend)?;
            let package = run_manager_future(backend, manager.info(name))?;
            Ok(package.map(|package| types::PackageInfo {
                name: package.name,
                version: package.version,
                description: package.description,
                url: None,
                size: 0,
                install_size: None,
                download_size: None,
                repo: source_repo_name(package.source).to_string(),
                depends: Vec::new(),
                licenses: Vec::new(),
                installed: package.installed,
            }))
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            apt::get_sync_pkg_info(name),
            "Debian live APT backend is not enabled to query {name}"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::get_package_info(name),
            "Arch package backend is not enabled to query {name}"
        ),
    }
}

pub fn list_orphans_fast() -> anyhow::Result<Vec<String>> {
    list_orphans_fast_for(resolve_backend()?)
}

fn list_orphans_fast_for(backend: Backend) -> anyhow::Result<Vec<String>> {
    match backend {
        Backend::Mock => Ok(Vec::new()),
        Backend::Fedora => dispatch_feature!(
            feature = "fedora",
            block_on_live(dnf::DnfPackageManager::orphan_packages()),
            "Fedora package backend is not enabled in this build"
        ),
        Backend::MacOS => {
            anyhow::bail!("Homebrew does not expose an orphan package listing")
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            debian_db::list_orphans_fast(),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_direct::list_orphans_fast(),
            "Arch package backend is not enabled in this build"
        ),
    }
}

#[cfg(feature = "debian")]
fn counts_from_debian_db() -> anyhow::Result<(usize, usize, usize)> {
    let installed = debian_db::list_installed_fast()?;
    let total = installed.len();
    let explicit = installed
        .iter()
        .filter(|package| package.is_explicit)
        .count();
    let orphans = debian_db::list_orphans_fast()?.len();
    Ok((total, explicit, orphans))
}

pub fn get_counts() -> anyhow::Result<(usize, usize, usize)> {
    get_counts_for(resolve_backend()?)
}

fn get_counts_for(backend: Backend) -> anyhow::Result<(usize, usize, usize)> {
    match backend {
        Backend::Mock | Backend::Fedora => {
            let manager = manager_for(backend)?;
            let (total, explicit, orphans, _) =
                run_manager_future(backend, manager.get_status(false))?;
            Ok((total, explicit, orphans))
        }
        Backend::MacOS => dispatch_feature!(
            any(feature = "macos", target_os = "macos"),
            block_on_live(homebrew::HomebrewPackageManager::new().inventory_counts()),
            "Homebrew package backend is not enabled in this build"
        ),
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            counts_from_debian_db(),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            pacman_db::get_counts_fast(),
            "Arch package backend is not enabled in this build"
        ),
    }
}

pub fn get_system_status() -> anyhow::Result<(usize, usize, usize, usize)> {
    get_system_status_for(resolve_backend()?)
}

fn get_system_status_for(backend: Backend) -> anyhow::Result<(usize, usize, usize, usize)> {
    match backend {
        Backend::Mock | Backend::Fedora | Backend::MacOS => {
            let manager = manager_for(backend)?;
            run_manager_future(backend, manager.get_status(false))
        }
        Backend::Debian => dispatch_feature!(
            feature = "debian",
            apt::get_system_status(),
            "Debian live APT backend is not enabled in this build"
        ),
        Backend::Arch => dispatch_feature!(
            feature = "arch",
            alpm_ops::get_system_status(),
            "Arch package backend is not enabled in this build"
        ),
    }
}

#[cfg(feature = "arch")]
pub use alpm_direct::clear_alpm_cache;
#[cfg(feature = "arch")]
pub use alpm_ops::{
    TransactionKind, clean_cache, clean_cache_preview, display_pkg_info, execute_transaction,
    get_sync_pkg_info, get_update_list, list_orphans_direct,
};
#[cfg(feature = "arch")]
pub use arch::{ArchPackageManager, is_installed, list_explicit, list_orphans, remove_orphans};
#[cfg(feature = "arch")]
pub use aur::{AurClient, AurPackageDetail, search_detailed};
#[cfg(feature = "arch")]
pub use pacman_db::{check_updates_cached, get_local_package, invalidate_caches};
#[cfg(feature = "arch")]
pub use parallel_sync::sync_databases_parallel;
pub use traits::{InstalledCatalogObservation, PackageManager};
pub use types::{LocalPackage, SyncPackage};

/// Selected live package backend. Mock is available only under explicit test mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Arch,
    Debian,
    Fedora,
    MacOS,
    Mock,
}

/// Search identity semantics selected from the live backend, never from a name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchNameKind {
    Literal,
    RpmIdentity,
}

impl SearchNameKind {
    pub(crate) const fn from_backend(backend: Backend) -> Self {
        match backend {
            Backend::Fedora => Self::RpmIdentity,
            _ => Self::Literal,
        }
    }

    pub(crate) fn for_manager(name: &str, test_mode: bool) -> Self {
        if name == "dnf" && !test_mode {
            Self::RpmIdentity
        } else {
            Self::Literal
        }
    }

    /// Borrow the exact matching key while retaining the qualified display identity.
    pub(crate) fn exact_key<'a>(self, query: &str, name: &'a str) -> Option<&'a str> {
        if name == query {
            return Some(name);
        }
        if self == Self::RpmIdentity {
            let (basename, architecture) = name.rsplit_once('.')?;
            if !basename.is_empty() && !architecture.is_empty() && basename == query {
                return Some(basename);
            }
        }
        None
    }
}

#[derive(Clone, Copy)]
struct CompiledBackends {
    arch: bool,
    debian: bool,
    fedora: bool,
    macos: bool,
    debian_pure: bool,
}

impl CompiledBackends {
    const fn current() -> Self {
        Self {
            arch: cfg!(feature = "arch"),
            debian: cfg!(feature = "debian"),
            fedora: cfg!(feature = "fedora"),
            macos: cfg!(any(feature = "macos", target_os = "macos")),
            debian_pure: cfg!(feature = "debian-pure"),
        }
    }
}

/// Pure selection policy: compiled features never substitute for the host's
/// actual package database. In particular `debian-pure` is an indexer, not a
/// backend that may operate on a live machine.
fn resolve_for(
    distro: crate::core::env::distro::Distro,
    compiled: CompiledBackends,
    test_mode: bool,
) -> anyhow::Result<Backend> {
    use crate::core::env::distro::Distro;
    if test_mode {
        return Ok(Backend::Mock);
    }
    let (backend, available, feature) = match distro {
        Distro::Arch => (Backend::Arch, compiled.arch, "arch"),
        Distro::Debian | Distro::Ubuntu => (Backend::Debian, compiled.debian, "debian"),
        Distro::Fedora => (Backend::Fedora, compiled.fedora, "fedora"),
        Distro::MacOS => (Backend::MacOS, compiled.macos, "macos"),
        Distro::Unknown => {
            anyhow::bail!("Unsupported Linux distribution: no live package backend can be selected")
        }
    };
    if available {
        return Ok(backend);
    }
    if matches!(distro, Distro::Debian | Distro::Ubuntu) && compiled.debian_pure {
        anyhow::bail!(
            "The Debian indexing feature is not a live APT backend. Install the Debian/Ubuntu omg build, or rebuild with --no-default-features --features debian,pgp,license"
        );
    }
    anyhow::bail!(
        "This omg binary lacks the {feature} package backend required by {distro:?}. Install the matching distro build, or rebuild with --no-default-features --features {feature},pgp,license"
    )
}

/// Select the host's compiled live package backend without touching package
/// databases or starting a daemon.
pub fn resolve_backend() -> anyhow::Result<Backend> {
    let test_mode = crate::core::paths::test_mode();
    resolve_for(
        crate::core::env::distro::detect_distro(),
        CompiledBackends::current(),
        test_mode,
    )
}

/// Get the appropriate package manager for the current distribution.
pub fn get_package_manager() -> anyhow::Result<Arc<dyn PackageManager>> {
    manager_for(resolve_backend()?)
}

pub(crate) fn manager_for(backend: Backend) -> anyhow::Result<Arc<dyn PackageManager>> {
    match backend {
        Backend::Mock => {
            let distro = std::env::var("OMG_TEST_DISTRO").unwrap_or_else(|_| "arch".to_string());
            Ok(Arc::new(mock::MockPackageManager::new(&distro)))
        }
        #[cfg(feature = "arch")]
        Backend::Arch => Ok(Arc::new(ArchPackageManager::new())),
        #[cfg(feature = "debian")]
        Backend::Debian => Ok(Arc::new(AptPackageManager::new())),
        #[cfg(feature = "fedora")]
        Backend::Fedora => Ok(Arc::new(dnf::DnfPackageManager::new())),
        #[cfg(any(feature = "macos", target_os = "macos"))]
        Backend::MacOS => Ok(Arc::new(homebrew::HomebrewPackageManager::new())),
        #[cfg(not(all(
            feature = "arch",
            feature = "debian",
            feature = "fedora",
            any(feature = "macos", target_os = "macos")
        )))]
        other => anyhow::bail!("The selected {other:?} package backend is not compiled in"),
    }
}

#[cfg(feature = "debian")]
pub use apt::{
    AptPackageManager, get_sync_pkg_info as apt_get_sync_pkg_info,
    get_system_status as apt_get_system_status,
    list_all_package_names as apt_list_all_package_names,
    list_installed_fast as apt_list_installed_fast, list_updates as apt_list_updates,
    remove_orphans as apt_remove_orphans,
};
#[cfg(any(feature = "debian", feature = "debian-pure"))]
pub use debian_db::{
    get_counts_fast as apt_get_counts_fast, get_info_fast as apt_get_info_fast,
    list_explicit_fast as apt_list_explicit_fast, search_fast as apt_search_fast,
};

#[cfg(all(
    any(feature = "debian", feature = "debian-pure"),
    not(feature = "debian")
))]
pub use debian_db::list_installed_fast as apt_list_installed_fast;

#[cfg(any(feature = "macos", target_os = "macos"))]
pub use homebrew::HomebrewPackageManager;

#[cfg(feature = "fedora")]
pub use dnf::DnfPackageManager;

#[cfg(test)]
mod backend_selection_tests {
    #[test]
    fn fedora_search_context_selection_and_exact_keys_are_explicit() {
        use super::{Backend, SearchNameKind};
        for backend in [
            Backend::Arch,
            Backend::Debian,
            Backend::MacOS,
            Backend::Mock,
        ] {
            assert_eq!(
                SearchNameKind::from_backend(backend),
                SearchNameKind::Literal
            );
        }
        assert_eq!(
            SearchNameKind::from_backend(Backend::Fedora),
            SearchNameKind::RpmIdentity
        );
        for name in ["dnf", "apt", "pacman", "brew", "homebrew", "mock", "DNF"] {
            for test_mode in [false, true] {
                assert_eq!(
                    SearchNameKind::for_manager(name, test_mode),
                    if name == "dnf" && !test_mode {
                        SearchNameKind::RpmIdentity
                    } else {
                        SearchNameKind::Literal
                    }
                );
            }
        }
        for (query, name, expected) in [
            ("tree", "tree.x86_64", Some("tree")),
            ("python3.13", "python3.13.x86_64", Some("python3.13")),
            ("tree.x86_64", "tree.x86_64", Some("tree.x86_64")),
            ("tree", "tree", Some("tree")),
            ("tree", "tree.", None),
            ("", ".x86_64", None),
            ("tree", "tree2.x86_64", None),
            ("tree", "tree.x86_64.aarch64", None),
        ] {
            assert_eq!(SearchNameKind::RpmIdentity.exact_key(query, name), expected);
            assert_eq!(
                SearchNameKind::Literal.exact_key(query, name),
                if name == query { Some(name) } else { None }
            );
        }
    }

    use super::{Backend, CompiledBackends, resolve_for};
    use crate::core::env::distro::Distro;

    const ARCH: CompiledBackends = CompiledBackends {
        arch: true,
        debian: false,
        fedora: false,
        macos: false,
        debian_pure: false,
    };
    const DEBIAN: CompiledBackends = CompiledBackends {
        arch: false,
        debian: true,
        ..ARCH
    };
    const FEDORA: CompiledBackends = CompiledBackends {
        arch: false,
        fedora: true,
        ..ARCH
    };

    #[test]
    fn only_the_matching_live_backend_is_selected() {
        for (distro, compiled, expected) in [
            (Distro::Arch, ARCH, Backend::Arch),
            (Distro::Debian, DEBIAN, Backend::Debian),
            (Distro::Ubuntu, DEBIAN, Backend::Debian),
            (Distro::Fedora, FEDORA, Backend::Fedora),
            (
                Distro::MacOS,
                CompiledBackends {
                    macos: true,
                    ..ARCH
                },
                Backend::MacOS,
            ),
            (
                Distro::Fedora,
                CompiledBackends {
                    fedora: true,
                    ..ARCH
                },
                Backend::Fedora,
            ),
            (
                Distro::Debian,
                CompiledBackends {
                    debian: true,
                    ..ARCH
                },
                Backend::Debian,
            ),
        ] {
            assert_eq!(resolve_for(distro, compiled, false).unwrap(), expected);
        }
    }

    #[test]
    fn wrong_or_index_only_features_fail_with_build_guidance() {
        for (distro, compiled, required) in [
            (Distro::Debian, ARCH, "debian"),
            (Distro::Ubuntu, ARCH, "debian"),
            (Distro::Fedora, ARCH, "fedora"),
            (Distro::Arch, DEBIAN, "arch"),
            (Distro::Debian, FEDORA, "debian"),
            (
                Distro::Debian,
                CompiledBackends {
                    arch: false,
                    debian_pure: true,
                    ..ARCH
                },
                "debian",
            ),
        ] {
            let message = resolve_for(distro, compiled, false)
                .expect_err("wrong backend must fail")
                .to_string();
            assert!(message.contains(required), "{message}");
            assert!(message.contains("--no-default-features"), "{message}");
        }
        assert!(resolve_for(Distro::Unknown, ARCH, false).is_err());
    }

    #[test]
    fn explicit_test_mode_selects_mock_without_a_live_backend() {
        assert_eq!(
            resolve_for(Distro::Unknown, ARCH, true).unwrap(),
            Backend::Mock
        );
        assert_eq!(
            resolve_for(Distro::Fedora, FEDORA, false).unwrap(),
            Backend::Fedora
        );
    }

    #[test]
    fn empty_feature_set_refuses_every_live_host_but_allows_explicit_mock() {
        let none = CompiledBackends {
            arch: false,
            debian: false,
            fedora: false,
            macos: false,
            debian_pure: false,
        };
        for (host, feature) in [
            (Distro::Arch, "arch"),
            (Distro::Debian, "debian"),
            (Distro::Ubuntu, "debian"),
            (Distro::Fedora, "fedora"),
            (Distro::MacOS, "macos"),
        ] {
            let message = resolve_for(host, none, false).unwrap_err().to_string();
            assert!(
                message.contains(&format!("lacks the {feature} package backend")),
                "{message}"
            );
            assert!(
                message.contains(&format!(
                    "--no-default-features --features {feature},pgp,license"
                )),
                "{message}"
            );
            assert_eq!(resolve_for(host, none, true).unwrap(), Backend::Mock);
        }
        assert!(resolve_for(Distro::Unknown, none, false).is_err());
        assert_eq!(
            resolve_for(Distro::Unknown, none, true).unwrap(),
            Backend::Mock
        );
    }

    #[test]
    fn mixed_features_keep_host_selection_and_macos_refusal_precise() {
        let mixed = CompiledBackends {
            arch: true,
            debian: true,
            fedora: true,
            macos: true,
            debian_pure: true,
        };
        for (host, expected) in [
            (Distro::Arch, Backend::Arch),
            (Distro::Debian, Backend::Debian),
            (Distro::Ubuntu, Backend::Debian),
            (Distro::Fedora, Backend::Fedora),
            (Distro::MacOS, Backend::MacOS),
        ] {
            assert_eq!(resolve_for(host, mixed, false).unwrap(), expected);
            assert_eq!(resolve_for(host, mixed, true).unwrap(), Backend::Mock);
        }
        let unavailable = CompiledBackends {
            macos: false,
            ..mixed
        };
        let message = resolve_for(Distro::MacOS, unavailable, false)
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("lacks the macos package backend required by MacOS"),
            "{message}"
        );
    }

    #[test]
    fn pure_indexer_refuses_both_debian_hosts_even_with_other_live_features() {
        let indexer = CompiledBackends {
            debian: false,
            debian_pure: true,
            fedora: true,
            macos: true,
            ..ARCH
        };
        for host in [Distro::Debian, Distro::Ubuntu] {
            let message = resolve_for(host, indexer, false).unwrap_err().to_string();
            assert_eq!(
                message,
                "The Debian indexing feature is not a live APT backend. Install the Debian/Ubuntu omg build, or rebuild with --no-default-features --features debian,pgp,license"
            );
            assert_eq!(resolve_for(host, indexer, true).unwrap(), Backend::Mock);
        }
    }

    #[test]
    #[serial_test::serial]
    fn backend_dispatch_helpers_cover_mock_live_and_uncompiled_paths() {
        let dir = tempfile::tempdir().expect("temp mock data dir");
        assert_eq!(
            super::run_manager_future(Backend::Arch, async { Ok::<_, anyhow::Error>(42) })
                .expect("live runtime runner"),
            42
        );
        assert_eq!(super::fallback_install_reason(Backend::Mock), "explicit");
        assert_eq!(super::fallback_install_reason(Backend::Fedora), "unknown");
        assert_eq!(
            super::source_repo_name(crate::core::PackageSource::Official),
            "official"
        );
        assert_eq!(
            super::source_repo_name(crate::core::PackageSource::Aur),
            "aur"
        );

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                (
                    "OMG_DATA_DIR",
                    Some(dir.path().to_str().expect("utf8 path")),
                ),
            ],
            || {
                let matches = super::search_sync("git").expect("mock search_sync");
                assert!(matches.iter().any(|pkg| pkg.name == "git"));
                assert!(super::list_explicit_fast().is_ok());
                assert!(super::list_installed_fast().is_ok());
                assert!(super::is_installed_fast("pacman").is_ok());
                let info = super::get_package_info("git")
                    .expect("mock package info")
                    .expect("git exists in mock db");
                assert_eq!(info.repo, "official");
                assert!(super::list_orphans_fast().expect("mock orphans").is_empty());
                let _ = super::get_counts().expect("mock counts");
                let _ = super::get_system_status().expect("mock system status");
            },
        );

        assert!(super::list_orphans_fast_for(Backend::MacOS).is_err());

        #[cfg(not(feature = "debian"))]
        {
            assert!(super::search_sync_for(Backend::Debian, "git").is_err());
            assert!(super::list_explicit_fast_for(Backend::Debian).is_err());
            assert!(super::list_installed_fast_for(Backend::Debian).is_err());
            assert!(super::is_installed_fast_for(Backend::Debian, "git").is_err());
            assert!(super::get_package_info_for(Backend::Debian, "git").is_err());
            assert!(super::list_orphans_fast_for(Backend::Debian).is_err());
            assert!(super::get_counts_for(Backend::Debian).is_err());
            assert!(super::get_system_status_for(Backend::Debian).is_err());
        }

        #[cfg(not(feature = "arch"))]
        assert!(super::search_sync_for(Backend::Arch, "git").is_err());

        #[cfg(not(feature = "fedora"))]
        {
            assert!(super::is_installed_fast_for(Backend::Fedora, "git").is_err());
            assert!(super::list_orphans_fast_for(Backend::Fedora).is_err());
        }

        #[cfg(not(any(feature = "macos", target_os = "macos")))]
        assert!(super::get_counts_for(Backend::MacOS).is_err());

        #[cfg(feature = "arch")]
        {
            let root = dir.path().join("arch-root");
            let db = root.join("var/lib/pacman");
            let local = db.join("local");
            let sync = db.join("sync");
            std::fs::create_dir_all(local.join("pacman-1.0-1")).expect("local pkg dir");
            std::fs::create_dir_all(&sync).expect("sync dir");
            std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").expect("db version");
            std::fs::write(
                local.join("pacman-1.0-1/desc"),
                "%NAME%\npacman\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n%REASON%\n0\n\n",
            )
            .expect("local desc");
            let conf = dir.path().join("pacman.conf");
            std::fs::write(&conf, "[options]\nSigLevel = Never\n").expect("pacman.conf");
            crate::core::paths::set_test_overrides(Some(root), Some(db));
            super::clear_alpm_cache();
            temp_env::with_vars(
                [
                    ("OMG_TEST_MODE", None),
                    ("OMG_PACMAN_CONF", Some(conf.as_os_str())),
                    ("OMG_PACMAN_LOCAL_DIR", None),
                    ("OMG_PACMAN_SYNC_DIR", None),
                    ("OMG_CONFIG_DIR", Some(dir.path().as_os_str())),
                ],
                || {
                    assert!(
                        super::search_sync_for(Backend::Arch, "pacman")
                            .expect("arch search_sync")
                            .is_empty()
                    );
                    let installed =
                        super::list_installed_fast_for(Backend::Arch).expect("arch installed");
                    assert_eq!(installed.len(), 1);
                    assert_eq!(installed[0].name, "pacman");
                    assert!(
                        super::list_orphans_fast_for(Backend::Arch)
                            .expect("arch orphans")
                            .is_empty()
                    );
                },
            );
            crate::core::paths::reset_test_overrides();
            super::clear_alpm_cache();
        }
    }

    #[test]
    fn block_on_live_works_outside_and_inside_tokio_runtime() {
        let init_err = super::live_runtime_from(&Err("init failed".to_string()))
            .expect_err("runtime init failure must propagate");
        assert!(init_err.to_string().contains("init failed"));
        assert_eq!(
            super::block_on_live(async { Ok::<_, anyhow::Error>(7) })
                .expect("direct block_on_live"),
            7
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("outer runtime");
        let nested =
            rt.block_on(async { super::block_on_live(async { Ok::<_, anyhow::Error>(9) }) });
        assert_eq!(nested.expect("nested block_on_live"), 9);
    }

    #[test]
    fn package_to_sync_package_preserves_package_source_repo() {
        let aur_pkg = crate::core::Package {
            name: "yay".to_string(),
            version: super::parse_version_or_zero("12.0"),
            description: "AUR helper".to_string(),
            source: crate::core::PackageSource::Aur,
            installed: true,
        };
        let sync_pkg = super::package_to_sync_package(aur_pkg);
        assert_eq!(sync_pkg.repo, "aur");
        assert!(sync_pkg.installed);

        let official_pkg = crate::core::Package {
            name: "git".to_string(),
            version: super::parse_version_or_zero("2.45"),
            description: "VCS".to_string(),
            source: crate::core::PackageSource::Official,
            installed: false,
        };
        assert_eq!(
            super::package_to_sync_package(official_pkg).repo,
            "official"
        );
    }

    #[test]
    fn read_regular_file_bounded_handles_missing_predicate_limits_and_non_regular() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("missing.bin");
        assert_eq!(
            super::read_regular_file_bounded_sync(&missing, 16).expect("missing returns None"),
            None
        );

        let file = dir.path().join("data.bin");
        std::fs::write(&file, b"hello").expect("write file");
        assert_eq!(
            super::read_regular_file_bounded_sync(&file, 16).expect("read bounded"),
            Some(b"hello".to_vec())
        );
        assert!(
            super::read_regular_file_bounded_sync_if(&file, 16, |_| Ok(false))
                .expect("rejected by predicate")
                .is_none()
        );
        let oversized =
            super::read_regular_file_bounded_sync(&file, 4).expect_err("oversized file must fail");
        assert!(oversized.to_string().contains("exceeds 4 byte limit"));

        let dir_err =
            super::read_regular_file_bounded_sync(dir.path(), 16).expect_err("directory must fail");
        assert!(dir_err.to_string().contains("not a regular file"));

        #[cfg(unix)]
        {
            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&file, &link).expect("symlink");
            assert!(super::read_regular_file_bounded_sync(&link, 16).is_err());
        }
    }
}
