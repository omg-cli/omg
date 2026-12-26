//! Info/display functionality for packages

use anyhow::{Context, Result};
use std::time::Duration;

use crate::cli::{style, ui};
#[cfg(unix)]
use crate::core::client::SyncDaemonClient;
#[cfg(unix)]
use crate::daemon::protocol::WirePackageSource;
use crate::package_managers::get_package_manager;

#[cfg(feature = "arch")]
use crate::package_managers::aur::{AUR_RPC_URL, info_detailed_at};

const DAEMON_INFO_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(feature = "arch")]
const AUR_INFO_TIMEOUT: Duration = Duration::from_secs(8);

#[cfg(any(unix, feature = "fedora", feature = "macos", test))]
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum DnfInfoSource {
    RpmDatabase,
    DnfRepository,
    #[cfg(unix)]
    Dnf,
}

#[cfg(any(unix, feature = "fedora", feature = "macos", test))]
impl DnfInfoSource {
    #[cfg(any(feature = "fedora", feature = "macos", target_os = "macos", test))]
    fn from_installed(installed: bool) -> Self {
        if installed {
            Self::RpmDatabase
        } else {
            Self::DnfRepository
        }
    }

    #[cfg(unix)]
    fn from_daemon_repo(repo: &str) -> Self {
        match repo {
            crate::daemon::protocol::DNF_SYSTEM_REPO => Self::RpmDatabase,
            // Older daemons provide this placeholder for both DNF lookups.
            "official" => Self::Dnf,
            _ => Self::DnfRepository,
        }
    }

    #[cfg(any(unix, feature = "fedora", feature = "macos", test))]
    fn label(self) -> &'static str {
        match self {
            Self::RpmDatabase => "Installed RPM database",
            Self::DnfRepository => "Configured DNF repository",
            #[cfg(unix)]
            Self::Dnf => "DNF (repository unspecified)",
        }
    }
}

fn validate_info_selector(package: &str) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        return crate::package_managers::DnfPackageManager::validate_query_selector(package);
    }
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if backend == crate::package_managers::Backend::Debian {
        return crate::core::security::validation::validate_debian_package_selector(package)
            .map_err(Into::into);
    }
    let _ = backend;
    crate::core::security::validate_package_name(package).map_err(Into::into)
}

/// Show package information (Synchronous fast-path)
pub fn info_sync(package: &str) -> Result<bool> {
    let backend = crate::package_managers::resolve_backend()?;
    if let Err(e) = validate_info_selector(package) {
        anyhow::bail!("Invalid package name: {e}");
    }

    if backend == crate::package_managers::Backend::Mock {
        let pm = get_package_manager()?;
        if let Some(info) = futures::executor::block_on(manager_info(pm.as_ref(), package))? {
            display_manager_info(&info, pm.name());
            return Ok(true);
        }
        return Ok(false);
    }

    #[cfg(feature = "debian")]
    if backend == crate::package_managers::Backend::Debian {
        if let Some(info) = crate::package_managers::apt_get_sync_pkg_info(package)? {
            display_package_info(&info);
            return Ok(true);
        }
        return Ok(false);
    }

    #[cfg(unix)]
    if let Ok(mut client) = SyncDaemonClient::acquire_with_timeout(DAEMON_INFO_TIMEOUT)
        && let Ok(info) = client.info(package)
    {
        display_detailed_info(&info, backend)?;
        crate::core::usage::track_info();
        return Ok(true);
    }

    let pm = get_package_manager()?;

    if pm.name() == "pacman" {
        #[cfg(feature = "arch")]
        {
            if let Some(info) = crate::package_managers::get_sync_pkg_info(package)
                .with_context(|| format!("Failed to look up {package} in official repositories"))?
            {
                // display_pkg_info already renders the Source row.
                crate::package_managers::display_pkg_info(&info);
                crate::core::usage::track_info();
                return Ok(true);
            }
        }
    }

    Ok(false)
}

#[cfg(unix)]
fn daemon_installation_selector(
    backend: crate::package_managers::Backend,
    info: &crate::daemon::protocol::DetailedPackageInfo,
) -> std::borrow::Cow<'_, str> {
    if backend == crate::package_managers::Backend::Fedora
        && let Some((name, arch)) = info.name.rsplit_once('.')
        && !name.is_empty()
        && !arch.is_empty()
    {
        let epoch = if info.version.contains(':') { "" } else { "0:" };
        return std::borrow::Cow::Owned(format!("{name}-{epoch}{}.{arch}", info.version));
    }
    std::borrow::Cow::Borrowed(&info.name)
}

#[cfg(unix)]
fn daemon_info_source_label(
    info: &crate::daemon::protocol::DetailedPackageInfo,
    backend: crate::package_managers::Backend,
) -> String {
    if backend == crate::package_managers::Backend::Fedora {
        DnfInfoSource::from_daemon_repo(&info.repo).label().into()
    } else if info.source != WirePackageSource::Aur {
        format!(
            "Official repository ({})",
            style::info(&style::sanitize_terminal_text(&info.repo))
        )
    } else {
        style::warning("AUR (Arch User Repository)")
    }
}

#[cfg(unix)]
fn display_detailed_info(
    info: &crate::daemon::protocol::DetailedPackageInfo,
    backend: crate::package_managers::Backend,
) -> Result<()> {
    let selector = daemon_installation_selector(backend, info);
    let installed = crate::package_managers::is_installed_fast(&selector)
        .context("Failed to query local package installation state")?;
    display_detailed_info_with_installed(info, backend, installed);
    Ok(())
}

#[cfg(unix)]
fn display_detailed_info_with_installed(
    info: &crate::daemon::protocol::DetailedPackageInfo,
    backend: crate::package_managers::Backend,
    installed: bool,
) {
    let source_label = daemon_info_source_label(info, backend);
    ui::print_package_info(
        &ui::InfoCore {
            name: &info.name,
            version: &info.version,
            source: &source_label,
            installed,
            description: &info.description,
        },
        &ui::InfoExtras {
            url: Some(info.url.as_str()).filter(|url| !url.is_empty()),
            size: Some(info.size),
            download: Some(info.download_size),
            licenses: &info.licenses,
            depends: &info.depends,
            maintainer: None,
            votes: None,
            popularity: None,
            out_of_date: false,
        },
    );
}

#[cfg(unix)]
fn daemon_info_json(
    info: &crate::daemon::protocol::DetailedPackageInfo,
    installed: bool,
    backend: crate::package_managers::Backend,
) -> Result<serde_json::Value> {
    let mut value =
        serde_json::to_value(info).context("Failed to serialize daemon package info")?;
    let fields = value
        .as_object_mut()
        .context("Daemon package info must serialize as an object")?;
    fields.insert("installed".into(), serde_json::Value::Bool(installed));
    if backend == crate::package_managers::Backend::Fedora {
        fields.insert(
            "source".into(),
            serde_json::json!(DnfInfoSource::from_daemon_repo(&info.repo)),
        );
        if info.repo == "official" {
            fields.insert("repo".into(), serde_json::Value::String(String::new()));
        }
    }
    Ok(value)
}

#[cfg(any(feature = "fedora", feature = "macos", target_os = "macos", test))]
fn format_native_manager_info_json(
    info: &crate::core::Package,
    backend: crate::package_managers::Backend,
) -> Result<String> {
    let mut value = serde_json::to_value(info).context("Failed to serialize package info")?;
    if backend == crate::package_managers::Backend::Fedora {
        value["source"] = serde_json::json!(DnfInfoSource::from_installed(info.installed));
    }
    serde_json::to_string_pretty(&value).context("Failed to serialize package info as JSON")
}

#[cfg(any(feature = "fedora", feature = "macos", target_os = "macos", test))]
fn native_manager_info_source_label(manager: &str, installed: bool) -> String {
    if manager == "dnf" {
        DnfInfoSource::from_installed(installed).label().into()
    } else {
        format!("Official repository ({manager})")
    }
}

pub async fn info(package: &str) -> Result<()> {
    info_with_json(package, false).await
}

pub async fn info_with_json(package: &str, json: bool) -> Result<()> {
    if let Err(error) = validate_info_selector(package) {
        anyhow::bail!("Invalid package name: {error}");
    }

    if json {
        return info_json(package).await;
    }

    info_text(package, false).await
}

#[doc(hidden)]
pub async fn info_after_fast_miss(package: &str) -> Result<()> {
    validate_info_selector(package).context("Invalid package name")?;
    info_text(package, true).await
}

async fn info_text(package: &str, sync_missed: bool) -> Result<()> {
    info_fallback(
        package,
        sync_missed,
        #[cfg(feature = "arch")]
        AUR_RPC_URL,
    )
    .await
}

#[cfg(feature = "arch")]
async fn aur_package_installed(name: &str) -> Result<bool> {
    let pkg = name.to_owned();
    tokio::task::spawn_blocking(move || crate::package_managers::is_installed_fast(&pkg))
        .await
        .context("Local installation check task failed")?
        .with_context(|| format!("Failed to query local installation state for {name}"))
}

async fn info_json(package: &str) -> Result<()> {
    info_json_at(
        package,
        #[cfg(feature = "arch")]
        AUR_RPC_URL,
    )
    .await
}

async fn info_json_at(package: &str, #[cfg(feature = "arch")] aur_rpc: &str) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    if backend == crate::package_managers::Backend::Mock {
        let pm = get_package_manager()?;
        let info = manager_info(pm.as_ref(), package)
            .await?
            .with_context(|| format!("Package '{package}' not found"))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&info)
                .context("Failed to serialize package info as JSON")?
        );
        return Ok(());
    }

    #[cfg(unix)]
    if let Ok(Ok(info)) = tokio::time::timeout(DAEMON_INFO_TIMEOUT, async {
        let mut client = crate::core::client::DaemonClient::connect().await?;
        client.info(package).await
    })
    .await
    {
        // Installation state belongs to the local package database, not the
        // daemon's warm repository record.
        let selector = daemon_installation_selector(backend, &info);
        let installed = get_package_manager()?
            .is_installed(&selector)
            .await
            .context("Failed to query local package installation state")?;
        let json_str = serde_json::to_string_pretty(&daemon_info_json(&info, installed, backend)?)
            .context("Failed to serialize package info as JSON")?;
        println!("{json_str}");
        return Ok(());
    }

    #[cfg(feature = "debian")]
    if backend == crate::package_managers::Backend::Debian {
        let pkg = package.to_owned();
        let info = tokio::task::spawn_blocking(move || {
            crate::package_managers::apt_get_sync_pkg_info(&pkg)
        })
        .await
        .context("APT package lookup task failed")??
        .with_context(|| format!("Package '{package}' not found"))?;
        let (name, version, description, installed) =
            (info.name, info.version, info.description, info.installed);
        let json_obj = serde_json::json!({
            "name": name,
            "version": version,
            "description": description,
            "installed": installed,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&json_obj)
                .context("Failed to serialize package info as JSON")?
        );
        return Ok(());
    }

    let pm = get_package_manager()?;
    if pm.name() == "pacman" {
        #[cfg(feature = "arch")]
        {
            let pkg = package.to_owned();
            if let Some(info) = tokio::task::spawn_blocking(move || {
                crate::package_managers::get_sync_pkg_info(&pkg)
            })
            .await
            .context("Official package lookup task failed")?
            .with_context(|| format!("Failed to look up {package} in official repositories"))?
            {
                let json_obj = serde_json::json!({
                    "name": info.name,
                    "version": info.version.to_string(),
                    "description": info.description,
                    "url": info.url,
                    "size": info.size,
                    "install_size": info.install_size,
                    "download_size": info.download_size,
                    "repo": info.repo,
                    "depends": info.depends,
                    "licenses": info.licenses,
                    "installed": info.installed,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json_obj)
                        .context("Failed to serialize package info as JSON")?
                );
                return Ok(());
            }
        }

        // Fall back to AUR in JSON mode just like text mode when the daemon is
        // unavailable and the package is not in official Arch repositories.
        #[cfg(feature = "arch")]
        {
            let details =
                tokio::time::timeout(AUR_INFO_TIMEOUT, info_detailed_at(aur_rpc, package))
                    .await
                    .with_context(|| format!("Timed out looking up {package} on the AUR"))?
                    .with_context(|| format!("Failed to look up {package} on the AUR"))?;
            if let Some(pkg) = details {
                let installed = aur_package_installed(&pkg.name).await?;
                let json_obj = serde_json::json!({
                    "name": pkg.name,
                    "version": pkg.version,
                    "description": pkg.description.unwrap_or_default(),
                    "url": "",
                    "size": 0u64,
                    "download_size": 0u64,
                    "repo": "aur",
                    "depends": Vec::<String>::new(),
                    "licenses": Vec::<String>::new(),
                    "source": "aur",
                    "maintainer": pkg.maintainer,
                    "votes": pkg.num_votes,
                    "popularity": pkg.popularity,
                    "out_of_date": pkg.out_of_date.is_some(),
                    "installed": installed,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json_obj)
                        .context("Failed to serialize package info as JSON")?
                );
                return Ok(());
            }
        }
    }

    #[cfg(any(feature = "fedora", feature = "macos", target_os = "macos"))]
    if pm.name() != "pacman"
        && let Some(info) = pm.info(package).await?
    {
        println!("{}", format_native_manager_info_json(&info, backend)?);
        return Ok(());
    }
    anyhow::bail!("Package '{package}' not found")
}

/// Async equivalent of `info_sync` so Tokio worker threads never block on
/// synchronous daemon sockets or ALPM/APT database reads.
#[cfg_attr(
    not(any(unix, feature = "arch", feature = "debian")),
    allow(clippy::unused_async)
)]
async fn info_direct_async(
    package: &str,
    backend: crate::package_managers::Backend,
) -> Result<bool> {
    #[cfg(not(any(unix, feature = "arch", feature = "debian")))]
    let _ = package;
    #[cfg(not(any(unix, feature = "debian")))]
    let _ = backend;

    #[cfg(feature = "debian")]
    if backend == crate::package_managers::Backend::Debian {
        let pkg = package.to_owned();
        if let Some(info) = tokio::task::spawn_blocking(move || {
            crate::package_managers::apt_get_sync_pkg_info(&pkg)
        })
        .await
        .context("APT package lookup task failed")??
        {
            display_package_info(&info);
            return Ok(true);
        }
        return Ok(false);
    }

    #[cfg(unix)]
    if let Ok(Ok(info)) = tokio::time::timeout(DAEMON_INFO_TIMEOUT, async {
        let mut client = crate::core::client::DaemonClient::connect().await?;
        client.info(package).await
    })
    .await
    {
        let selector = daemon_installation_selector(backend, &info);
        let installed = get_package_manager()?
            .is_installed(&selector)
            .await
            .context("Failed to query local package installation state")?;
        display_detailed_info_with_installed(&info, backend, installed);
        crate::core::usage::track_info();
        return Ok(true);
    }

    let pm = get_package_manager()?;
    if pm.name() == "pacman" {
        #[cfg(feature = "arch")]
        return info_direct_pacman_with(package, crate::package_managers::get_sync_pkg_info).await;
    }

    Ok(false)
}

#[cfg(feature = "arch")]
async fn info_direct_pacman_with<F>(package: &str, lookup: F) -> Result<bool>
where
    F: FnOnce(&str) -> Result<Option<crate::package_managers::types::PackageInfo>> + Send + 'static,
{
    let pkg = package.to_owned();
    let lookup_err = format!("Failed to look up {package} in official repositories");
    if let Some(info) = tokio::task::spawn_blocking(move || lookup(&pkg))
        .await
        .context("Official package lookup task failed")?
        .context(lookup_err)?
    {
        crate::package_managers::display_pkg_info(&info);
        crate::core::usage::track_info();
        return Ok(true);
    }
    Ok(false)
}

async fn info_fallback(
    package: &str,
    sync_missed: bool,
    #[cfg(feature = "arch")] aur_rpc: &str,
) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    if backend == crate::package_managers::Backend::Mock {
        let pm = get_package_manager()?;
        let info = manager_info(pm.as_ref(), package)
            .await?
            .with_context(|| format!("Package '{package}' not found. Try: omg search {package}"))?;
        display_manager_info(&info, pm.name());
        return Ok(());
    }

    if !sync_missed && info_direct_async(package, backend).await? {
        return Ok(());
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if backend == crate::package_managers::Backend::Debian {
        anyhow::bail!("Package '{package}' not found. Try: omg search {package}");
    }

    #[cfg(any(feature = "fedora", feature = "macos", target_os = "macos"))]
    if matches!(
        backend,
        crate::package_managers::Backend::Fedora | crate::package_managers::Backend::MacOS
    ) {
        let pm = get_package_manager()?;
        let info = pm
            .info(package)
            .await?
            .with_context(|| format!("Package '{package}' not found. Try: omg search {package}"))?;
        let version = info.version.to_string();
        let source = native_manager_info_source_label(pm.name(), info.installed);
        ui::print_package_info(
            &ui::InfoCore {
                name: &info.name,
                version: &version,
                source: &source,
                installed: info.installed,
                description: &info.description,
            },
            &ui::InfoExtras::none(),
        );
        return Ok(());
    }

    // Try AUR directly as final fallback (Arch only)
    #[cfg(feature = "arch")]
    {
        let pb = style::spinner("Looking up package on the AUR...");
        let lookup =
            tokio::time::timeout(AUR_INFO_TIMEOUT, info_detailed_at(aur_rpc, package)).await;
        pb.finish_and_clear();

        let details = lookup
            .with_context(|| format!("Timed out looking up {package} on the AUR"))?
            .with_context(|| format!("Failed to look up {package} on the AUR"))?;
        let Some(pkg) = details else {
            anyhow::bail!("Package '{package}' not found. Try: omg search {package}");
        };

        let description = pkg.description.as_deref().unwrap_or_default();
        let maintainer = pkg.maintainer.as_deref().unwrap_or("orphan");
        let source = style::warning("AUR (Arch User Repository)");
        let installed = aur_package_installed(&pkg.name).await?;
        ui::print_package_info(
            &ui::InfoCore {
                name: &pkg.name,
                version: &pkg.version,
                source: &source,
                installed,
                description,
            },
            &ui::InfoExtras {
                url: None,
                size: None,
                download: None,
                licenses: &[],
                depends: &[],
                maintainer: Some(maintainer),
                votes: Some(pkg.num_votes),
                popularity: Some(pkg.popularity),
                out_of_date: pkg.out_of_date.is_some(),
            },
        );
        Ok(())
    }

    #[cfg(not(feature = "arch"))]
    anyhow::bail!("Package '{package}' not found. Try: omg search {package}");
}

async fn manager_info(
    manager: &dyn crate::package_managers::PackageManager,
    package: &str,
) -> Result<Option<crate::core::Package>> {
    manager
        .info(package)
        .await
        .with_context(|| format!("Failed to query package '{package}'"))
}

fn display_manager_info(info: &crate::core::Package, manager_name: &str) {
    let version = info.version.to_string();
    let source = if manager_name == "pacman" && info.source == crate::core::PackageSource::Official
    {
        format!("Official repository ({manager_name})")
    } else {
        format!("{} ({manager_name})", info.source)
    };
    ui::print_package_info(
        &ui::InfoCore {
            name: &info.name,
            version: &version,
            source: &source,
            installed: info.installed,
            description: &info.description,
        },
        &ui::InfoExtras::none(),
    );
}

/// Display package info (debian only)
#[cfg(feature = "debian")]
fn display_package_info(info: &crate::package_managers::types::PackageInfo) {
    let version = info.version.to_string();
    let source = format!("Official repository ({})", style::info("apt"));
    let size = info.install_size.and_then(|size| u64::try_from(size).ok());
    ui::print_package_info(
        &ui::InfoCore {
            name: &info.name,
            version: &version,
            source: &source,
            installed: info.installed,
            description: &info.description,
        },
        &ui::InfoExtras {
            url: info.url.as_deref(),
            size,
            download: None,
            licenses: &[],
            depends: &info.depends,
            maintainer: None,
            votes: None,
            popularity: None,
            out_of_date: false,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::info_with_json;
    #[cfg(unix)]
    use crate::daemon::protocol::{DetailedPackageInfo, WirePackageSource};

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn info_json_aur_fallback_serializes_metadata_and_propagates_local_db_errors() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (catalog, root, db) = super::super::test_support::create_alpm_fixture();
        let conf = catalog.path().join("pacman.conf");
        std::fs::write(
            &conf,
            format!(
                "[options]\nRootDir = {}\nDBPath = {}\n",
                root.display(),
                db.display()
            ),
        )
        .expect("pacman.conf");

        let hit_body = r#"{"type":"multiinfo","results":[{"Name":"aur-demo","Version":"2-1","Description":"Fixture","Maintainer":"fixture","NumVotes":1,"Popularity":0.1,"OutOfDate":null,"FirstSubmitted":1,"LastModified":2}]}"#;
        let miss_body = r#"{"type":"multiinfo","results":[]}"#;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_TEST_DISTRO", None),
                ("OMG_PACMAN_CONF", Some(conf.to_str().expect("conf"))),
                (
                    "OMG_PACMAN_LOCAL_DIR",
                    Some(db.join("local").to_str().expect("local")),
                ),
                (
                    "OMG_CONFIG_DIR",
                    Some(catalog.path().to_str().expect("cfg")),
                ),
                ("OMG_DISABLE_DAEMON", Some("1")),
            ],
            || {
                let _restore = super::super::test_support::RestoreAlpm;
                crate::package_managers::alpm_direct::clear_alpm_cache();
                rt.block_on(async {
                    assert!(
                        !super::aur_package_installed("aur-demo")
                            .await
                            .expect("absent aur package is not installed")
                    );
                    let server = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("bind mock aur");
                    let endpoint = format!("http://{}/rpc", server.local_addr().expect("addr"));
                    let reply = tokio::spawn(async move {
                        for body in [hit_body, miss_body] {
                            let (mut stream, _) = server.accept().await.expect("accept");
                            let mut request = String::new();
                            BufReader::new(&mut stream)
                                .read_line(&mut request)
                                .await
                                .expect("read req");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            stream.write_all(resp.as_bytes()).await.expect("write resp");
                        }
                    });
                    super::info_json_at("aur-demo", &endpoint)
                        .await
                        .expect("AUR JSON fallback succeeds");
                    assert!(
                        super::info_json_at("missing-aur-demo", &endpoint)
                            .await
                            .is_err()
                    );
                    reply.await.expect("server join");
                });
            },
        );
    }

    #[cfg(feature = "arch")]
    #[test]
    #[ignore = "requires a native Arch backend and a private package catalog"]
    fn native_text_info_looks_up_one_character_aur_names() -> anyhow::Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        const NAME: &str =
            "cli::packages::info::tests::native_text_info_looks_up_one_character_aur_names";
        if crate::core::testing::run_isolated_test(NAME)
            || crate::config::Settings::rerun_test_unprivileged(NAME)
        {
            return Ok(());
        }
        assert_eq!(
            crate::package_managers::resolve_backend()?,
            crate::package_managers::Backend::Arch
        );
        let catalog = tempfile::tempdir()?;
        let root = catalog.path().join("root");
        let db = catalog.path().join("db");
        let conf = catalog.path().join("pacman.conf");
        std::fs::create_dir(&root)?;
        std::fs::create_dir_all(db.join("local"))?;
        std::fs::create_dir(db.join("sync"))?;
        std::fs::write(db.join("local/ALPM_DB_VERSION"), "9\n")?;
        let config = format!(
            "[options]\nRootDir = {}\nDBPath = {}\n",
            root.display(),
            db.display()
        );
        std::fs::write(&conf, config)?;
        temp_env::with_vars(
            [
                ("OMG_PACMAN_CONF", Some(conf.as_os_str())),
                ("OMG_CONFIG_DIR", Some(catalog.path().as_os_str())),
                ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
                for (body, error) in [
                    (Some(r#"{"type":"multiinfo","results":[{"Name":"x","Version":"2-1","Description":"Fixture","Maintainer":"fixture","NumVotes":1,"Popularity":0.1,"OutOfDate":null,"FirstSubmitted":1,"LastModified":2}]}"#), None),
                    (Some(r#"{"type":"multiinfo","results":[]}"#), Some("not found")),
                    (Some(r#"{"type":"error","error":"fixture error"}"#), Some("Failed to look up x on the AUR")),
                    (None, Some("Timed out looking up x on the AUR")),
                ] {
                    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                    let endpoint = format!("http://{}/rpc", server.local_addr()?);
                    let reply = tokio::spawn(async move {
                        let (mut stream, _) = server.accept().await?;
                        let mut request = String::new();
                        BufReader::new(&mut stream).read_line(&mut request).await?;
                        assert_eq!(request.trim_end(), "GET /rpc?v=5&type=info&arg[]=x HTTP/1.1");
                        if let Some(body) = body {
                            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                            stream.write_all(reply.as_bytes()).await?;
                        } else {
                            tokio::time::sleep(super::AUR_INFO_TIMEOUT + std::time::Duration::from_millis(100)).await;
                        }
                        anyhow::Ok(())
                    });
                    let result = super::info_fallback("x", false, &endpoint).await;
                    tokio::time::timeout(std::time::Duration::from_secs(2), reply).await???;
                    if let Some(error) = error {
                        assert!(result.expect_err("AUR lookup should fail").to_string().contains(error));
                    } else {
                        result?;
                    }
                }
                Ok(())
            })
            },
        )
    }

    #[cfg(unix)]
    #[test]
    fn daemon_json_info_reports_local_installation_state() {
        use crate::package_managers::Backend;

        let mut info = DetailedPackageInfo {
            name: "bash".into(),
            version: "5.3".into(),
            description: "Shell".into(),
            url: String::new(),
            size: 0,
            download_size: 0,
            repo: "core".into(),
            depends: Vec::new(),
            licenses: Vec::new(),
            source: WirePackageSource::Official,
        };
        for installed in [true, false] {
            let value =
                super::daemon_info_json(&info, installed, Backend::Arch).expect("daemon JSON info");
            assert_eq!(value["name"], "bash");
            assert_eq!(value["installed"], installed);
        }

        for (repo, source, installed, expected_repo, label) in [
            (
                crate::daemon::protocol::DNF_SYSTEM_REPO,
                "rpm_database",
                false,
                "@System",
                "Installed RPM database",
            ),
            ("", "dnf_repository", true, "", "Configured DNF repository"),
            ("official", "dnf", true, "", "DNF (repository unspecified)"),
        ] {
            info.repo = repo.into();
            let value = super::daemon_info_json(&info, installed, Backend::Fedora)
                .expect("Fedora daemon JSON info");
            assert_eq!(value["source"], source);
            assert_eq!(value["repo"], expected_repo);
            assert_eq!(value["installed"], installed);
            assert_eq!(
                super::daemon_info_source_label(&info, Backend::Fedora),
                label
            );
        }
        info.source = WirePackageSource::Apt;
        info.repo = "apt".into();
        assert!(
            super::daemon_info_source_label(&info, Backend::Debian).contains("Official repository")
        );
        info.source = WirePackageSource::Aur;
        assert!(
            super::daemon_info_source_label(&info, Backend::Arch)
                .contains("AUR (Arch User Repository)")
        );
        info.source = WirePackageSource::Official;
        info.repo = "core\x1b]52;c;secret\x07\nforged".into();
        let sanitized = super::daemon_info_source_label(&info, Backend::Arch);
        assert!(!sanitized.contains("\x1b]"));
        assert!(!sanitized.contains('\x07'));
        assert!(!sanitized.contains('\n'));
    }

    #[cfg(unix)]
    #[test]
    fn fedora_daemon_info_checks_the_returned_package_build() {
        use crate::package_managers::Backend;

        let mut info = DetailedPackageInfo {
            name: "example.libs.x86_64".into(),
            version: "2.0-3.fc44".into(),
            description: String::new(),
            url: String::new(),
            size: 0,
            download_size: 0,
            repo: "updates".into(),
            depends: Vec::new(),
            licenses: Vec::new(),
            source: WirePackageSource::Official,
        };
        assert_eq!(
            super::daemon_installation_selector(Backend::Fedora, &info),
            "example.libs-0:2.0-3.fc44.x86_64"
        );
        info.version = "1:2.0-3.fc44".into();
        assert_eq!(
            super::daemon_installation_selector(Backend::Fedora, &info),
            "example.libs-1:2.0-3.fc44.x86_64"
        );
        assert_eq!(
            super::daemon_installation_selector(Backend::Arch, &info),
            "example.libs.x86_64"
        );
    }

    #[tokio::test]
    async fn selected_manager_info_preserves_catalog_and_missing_results() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let manager =
            crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path());
        assert_eq!(
            crate::package_managers::PackageManager::name(&manager),
            "pacman"
        );
        let info = super::manager_info(&manager, "git")
            .await?
            .expect("catalog package");
        assert_eq!(info.name, "git");
        assert_eq!(info.version.to_string(), "2.43.0");
        assert!(!info.installed);
        assert!(
            super::manager_info(&manager, "missing-fixture-package")
                .await?
                .is_none()
        );
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn direct_package_info_labels_installed_and_available_rpm_builds() -> anyhow::Result<()> {
        use crate::package_managers::Backend;
        let directory = tempfile::tempdir()?;
        let manager =
            crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path());
        let mut info = super::manager_info(&manager, "git")
            .await?
            .expect("catalog package");

        for (installed, source, label) in [
            (true, "rpm_database", "Installed RPM database"),
            (false, "dnf_repository", "Configured DNF repository"),
        ] {
            info.installed = installed;
            let rendered = super::format_native_manager_info_json(&info, Backend::Fedora)?;
            let value: serde_json::Value = serde_json::from_str(&rendered)?;
            assert_eq!(value["source"], source);
            assert_eq!(value["installed"], installed);
            assert_eq!(value["name"], "git");
            assert_eq!(
                super::native_manager_info_source_label("dnf", installed),
                label
            );
        }
        let homebrew = super::format_native_manager_info_json(&info, Backend::MacOS)?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&homebrew)?,
            serde_json::to_value(&info)?
        );
        assert_eq!(
            super::native_manager_info_source_label("brew", false),
            "Official repository (brew)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn selected_manager_info_preserves_query_errors() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("mock_state_pacman.json");
        std::fs::write(&path, b"not json")?;
        let manager =
            crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path());
        let error = super::manager_info(&manager, "git")
            .await
            .expect_err("corrupt fixture must fail");
        assert!(error.to_string().contains("git"));
        assert!(
            error
                .chain()
                .any(|cause| cause.downcast_ref::<serde_json::Error>().is_some())
        );
        assert_eq!(std::fs::read(path)?, b"not json");
        Ok(())
    }

    #[tokio::test]
    async fn info_validates_names_before_every_output_path() {
        for json in [false, true] {
            let error = info_with_json("../invalid", json)
                .await
                .expect_err("invalid package names must fail before lookup");
            assert!(error.to_string().contains("Invalid package name"));
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn display_detailed_info_queries_installation_state_and_renders() -> anyhow::Result<()> {
        let data_dir = tempfile::tempdir()?;
        let info = DetailedPackageInfo {
            name: "git".into(),
            version: "2.43.0".into(),
            description: "Version control".into(),
            url: "https://git-scm.com".into(),
            size: 1024,
            download_size: 512,
            repo: "extra".into(),
            depends: vec!["curl".into()],
            licenses: vec!["GPL2".into()],
            source: WirePackageSource::Official,
        };
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_DISTRO", Some(std::ffi::OsStr::new("arch"))),
                ("OMG_DATA_DIR", Some(data_dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || super::display_detailed_info(&info, crate::package_managers::Backend::Arch),
        )
    }

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn info_direct_pacman_covers_hit_miss_and_error() -> anyhow::Result<()> {
        use std::io::Write as _;

        let (_dir, root, db) = super::super::test_support::create_alpm_fixture();
        for repo in ["core", "extra", "multilib"] {
            let mut sync_db = flate2::write::GzEncoder::new(
                std::fs::File::create(db.join(format!("sync/{repo}.db")))?,
                flate2::Compression::fast(),
            );
            sync_db.write_all(&[0u8; 1024])?;
            sync_db.finish()?;
        }
        let data_dir = tempfile::tempdir()?;
        let pacman_conf = data_dir.path().join("pacman.conf");
        let pacman_conf_body = format!(
            "[options]\nRootDir = {}\nDBPath = {}\nSigLevel = Never\n\n[core]\nServer = file:///nonexistent\n",
            root.display(),
            db.display()
        );
        std::fs::write(&pacman_conf, pacman_conf_body)?;
        let _restore = super::super::test_support::RestoreAlpm;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(db));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let fixture_info = crate::package_managers::types::PackageInfo {
            name: "demo".into(),
            version: crate::package_managers::parse_version_or_zero("1.0-1"),
            description: "Demo package".into(),
            url: Some("https://example.invalid".into()),
            size: 2048,
            install_size: Some(2048),
            download_size: Some(1024),
            repo: "extra".into(),
            depends: vec!["glibc".into()],
            licenses: vec!["MIT".into()],
            installed: false,
        };

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_TEST_DISTRO", None),
                ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new("1"))),
                ("OMG_DATA_DIR", Some(data_dir.path().as_os_str())),
                ("OMG_PACMAN_CONF", Some(pacman_conf.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || -> anyhow::Result<()> {
                runtime.block_on(async {
                    let found_absent = super::info_direct_async(
                        "absent-info-fixture",
                        crate::package_managers::Backend::Arch,
                    )
                    .await?;
                    assert!(!found_absent);

                    let found_hit =
                        super::info_direct_pacman_with("demo", |_| Ok(Some(fixture_info))).await?;
                    assert!(found_hit);

                    let lookup_err = super::info_direct_pacman_with("demo", |_| {
                        Err(anyhow::anyhow!("db read error"))
                    })
                    .await
                    .expect_err("lookup failure must propagate with context");
                    assert!(
                        lookup_err
                            .to_string()
                            .contains("Failed to look up demo in official repositories")
                    );
                    Ok(())
                })
            },
        )
    }

    #[test]
    #[serial_test::serial]
    fn info_direct_async_returns_false_for_non_pacman_manager() -> anyhow::Result<()> {
        let data_dir = tempfile::tempdir()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let found = temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_DISTRO", Some(std::ffi::OsStr::new("fedora"))),
                ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new("1"))),
                ("OMG_DATA_DIR", Some(data_dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                runtime.block_on(super::info_direct_async(
                    "absent-info-fixture",
                    crate::package_managers::Backend::Arch,
                ))
            },
        );
        assert!(!found?);
        Ok(())
    }
}
