use anyhow::{Context, Result};
use std::borrow::Cow;
use std::sync::LazyLock;

use crate::cli::{style, ui};
use crate::runtimes::{
    BunManager, DenoManager, DotnetManager, ErlangManager, GenericToolManager, GoManager,
    JavaManager, NodeManager, PhpManager, PiManager, PythonManager, RubyManager, RustManager,
    SUPPORTED_RUNTIMES, SwiftManager, ZigManager,
};

pub fn resolve_active_version(runtime: &str) -> Result<Option<String>> {
    resolve_active_version_in(runtime, None)
}

pub(crate) fn resolve_active_version_in(
    runtime: &str,
    data_dir: Option<&std::path::Path>,
) -> Result<Option<String>> {
    // File-based detection (.tool-versions, .nvmrc, ...) is keyed by canonical
    // tool names ("node", "python"), so aliases such as "nodejs" or "golang"
    // must be normalized before lookup.
    let runtime = canonical_runtime_name(runtime);
    let versions = crate::hooks::get_active_versions()?;
    if let Some(version) = versions.get(runtime.as_ref()) {
        return Ok(Some(version.clone()));
    }
    if is_managed_runtime(&runtime) {
        return Ok(match data_dir {
            Some(data_dir) => crate::runtimes::probe_version_in(&runtime, data_dir),
            None => crate::runtimes::probe_version(&runtime),
        });
    }
    Ok(None)
}

/// Resolve one fresh configuration snapshot for all known runtimes.
pub(crate) fn active_versions_in(data_dir: &std::path::Path) -> Result<Vec<(String, String)>> {
    let cwd = std::env::current_dir().context("Failed to get current directory")?;
    active_versions_at(&cwd, data_dir)
}

fn active_versions_at(
    cwd: &std::path::Path,
    data_dir: &std::path::Path,
) -> Result<Vec<(String, String)>> {
    let pins = crate::hooks::detect_versions(cwd)?;
    let versions = known_runtime_names()
        .iter()
        .filter_map(|&runtime| {
            let version = pins
                .get(runtime)
                .cloned()
                .or_else(|| crate::runtimes::probe_version_in(runtime, data_dir));
            version.map(|version| (runtime.to_string(), version))
        })
        .collect();
    Ok(versions)
}

fn known_runtime_names() -> &'static [&'static str] {
    static RUNTIMES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
        let mut runtimes: Vec<&'static str> = SUPPORTED_RUNTIMES
            .iter()
            .copied()
            .chain(
                crate::runtimes::tool_registry::REGISTRY_TOOLS
                    .iter()
                    .map(|tool| tool.name),
            )
            .collect();
        runtimes.sort_unstable();
        runtimes.dedup();
        runtimes
    });
    RUNTIMES.as_slice()
}

pub fn known_runtimes() -> Result<Vec<String>> {
    Ok(known_runtime_names()
        .iter()
        .map(|name| (*name).to_string())
        .collect())
}

/// Strip a single leading `v` prefix (Node tags like `v20.10.0`) while keeping
/// the rest of the string intact. Unlike `trim_start_matches`, this cannot
/// over-trim repeated prefixes (`trim_start_matches` would turn "vv1" into "1").
#[must_use]
fn strip_version_prefix(version: &str) -> &str {
    // https://doc.rust-lang.org/std/primitive.str.html#method.strip_prefix
    version.strip_prefix('v').unwrap_or(version)
}

trait ManagedRuntime {
    fn list_installed(&self) -> Result<Vec<String>>;
    fn use_version(&self, version: &str) -> Result<()>;
    async fn install(&self, version: &str) -> Result<()>;
}

macro_rules! impl_managed_runtime {
    ($($t:ty),+ $(,)?) => {
        $(
            impl ManagedRuntime for $t {
                fn list_installed(&self) -> Result<Vec<String>> { self.list_installed() }
                fn use_version(&self, version: &str) -> Result<()> { self.use_version(version) }
                async fn install(&self, version: &str) -> Result<()> { self.install(version).await }
            }
        )+
    };
}

impl_managed_runtime!(
    NodeManager,
    PythonManager,
    GoManager,
    RubyManager,
    JavaManager,
    BunManager,
    PiManager,
    DenoManager,
    GenericToolManager,
    ZigManager,
    DotnetManager,
    ErlangManager,
    PhpManager,
    SwiftManager
);

enum RuntimeDispatch {
    Node(NodeManager),
    Python(PythonManager),
    Rust(RustManager),
    Go(GoManager),
    Ruby(RubyManager),
    Java(JavaManager),
    Bun(BunManager),
    Pi(PiManager),
    Deno(DenoManager),
    Zig(ZigManager),
    Dotnet(DotnetManager),
    Erlang(ErlangManager),
    Php(PhpManager),
    Swift(SwiftManager),
    Generic(GenericToolManager),
}

macro_rules! dispatch_managed_runtime {
    ($value:expr, $mgr:ident => $body:expr) => {
        match $value {
            RuntimeDispatch::Node($mgr) => $body,
            RuntimeDispatch::Python($mgr) => $body,
            RuntimeDispatch::Go($mgr) => $body,
            RuntimeDispatch::Ruby($mgr) => $body,
            RuntimeDispatch::Java($mgr) => $body,
            RuntimeDispatch::Bun($mgr) => $body,
            RuntimeDispatch::Pi($mgr) => $body,
            RuntimeDispatch::Deno($mgr) => $body,
            RuntimeDispatch::Zig($mgr) => $body,
            RuntimeDispatch::Dotnet($mgr) => $body,
            RuntimeDispatch::Erlang($mgr) => $body,
            RuntimeDispatch::Php($mgr) => $body,
            RuntimeDispatch::Swift($mgr) => $body,
            RuntimeDispatch::Generic($mgr) => $body,
            RuntimeDispatch::Rust(_) => unreachable!("RustManager handled separately"),
        }
    };
}

impl RuntimeDispatch {
    fn from_canonical(canonical: &str) -> Option<Self> {
        Some(match canonical {
            "node" => Self::Node(NodeManager::new()),
            "python" => Self::Python(PythonManager::new()),
            "rust" => Self::Rust(RustManager::new()),
            "go" => Self::Go(GoManager::new()),
            "ruby" => Self::Ruby(RubyManager::new()),
            "java" => Self::Java(JavaManager::new()),
            "bun" => Self::Bun(BunManager::new()),
            "pi" => Self::Pi(PiManager::new()),
            "deno" => Self::Deno(DenoManager::new()),
            "zig" => Self::Zig(ZigManager::new()),
            "dotnet" => Self::Dotnet(DotnetManager::new()),
            "erlang" => Self::Erlang(ErlangManager::new()),
            "php" => Self::Php(PhpManager::new()),
            "swift" => Self::Swift(SwiftManager::new()),
            other => Self::Generic(GenericToolManager::for_name(other)?),
        })
    }

    async fn select(self, version: &str, restoring: bool) -> Result<()> {
        match self {
            Self::Rust(mgr) => {
                if restoring {
                    mgr.restore(version).await?;
                } else {
                    mgr.install(version).await?;
                }
            }
            Self::Php(mgr) if !restoring => return mgr.install(version).await,
            other => dispatch_managed_runtime!(other, mgr => install_or_use(mgr, version).await?),
        }
        Ok(())
    }

    fn uninstall(&self, version: &str) -> Result<()> {
        match self {
            Self::Rust(mgr) => mgr.uninstall(version),
            other => dispatch_managed_runtime!(other, mgr => mgr.uninstall(version)),
        }
    }

    async fn print_available(&self, canonical: &str) -> Result<()> {
        let pre_label = |pre: bool| Some(if pre { " (pre-release)" } else { "" }.to_string());

        match self {
            Self::Node(mgr) => {
                print_rows("Available remote versions", mgr.list_available(), |v| {
                    let lts = crate::runtimes::node::get_lts_name(v)
                        .map(|s| format!(" ({})", style::accent(s)))
                        .unwrap_or_default();
                    (&v.version, Some(lts))
                })
                .await?;
            }
            Self::Python(mgr) => {
                print_rows(
                    "Available remote versions (python-build-standalone)",
                    mgr.list_available(),
                    |v| (&v.version, pre_label(v.prerelease)),
                )
                .await?;
            }
            Self::Rust(mgr) => {
                print_rows("Available remote versions", mgr.list_available(), |v| {
                    (&v.version, Some(v.channel.clone()))
                })
                .await?;
            }
            Self::Go(mgr) => {
                print_rows("Available remote versions", mgr.list_available(), |v| {
                    let stable = if v.stable() { " (stable)" } else { "" };
                    (v.version(), Some(stable.to_string()))
                })
                .await?;
            }
            Self::Ruby(mgr) => {
                print_rows(
                    "Available remote versions (ruby-builder)",
                    mgr.list_available(),
                    |v| (&v.version, None),
                )
                .await?;
            }
            Self::Java(mgr) => {
                print_rows(
                    "Available remote versions (Adoptium)",
                    mgr.list_available(),
                    |v| {
                        let lts = if v.lts { " (LTS)" } else { "" };
                        (&v.version, Some(lts.to_string()))
                    },
                )
                .await?;
            }
            Self::Bun(mgr) => {
                print_rows("Available remote versions", mgr.list_available(), |v| {
                    (&v.version, pre_label(v.prerelease))
                })
                .await?;
            }
            Self::Pi(_) => {
                anyhow::bail!(
                    "Remote Pi version listing is not yet supported; specify an exact npm version"
                );
            }
            Self::Deno(mgr) => {
                print_rows(
                    "Available remote versions (denoland/deno)",
                    mgr.list_available(),
                    |v| (&v.version, pre_label(v.prerelease)),
                )
                .await?;
            }
            Self::Zig(mgr) => {
                print_rows(
                    "Available remote versions (ziglang.org)",
                    mgr.list_available(),
                    |v| (&v.version, None),
                )
                .await?;
            }
            Self::Dotnet(mgr) => {
                print_rows(
                    "Available remote versions (builds.dotnet.microsoft.com)",
                    mgr.list_available(),
                    |v| (&v.version, pre_label(v.prerelease)),
                )
                .await?;
            }
            Self::Erlang(mgr) => {
                print_rows(
                    "Available remote versions (builds.hex.pm / erlef/otp_builds)",
                    mgr.list_available(),
                    |v| (&v.version, None),
                )
                .await?;
            }
            Self::Swift(mgr) => {
                print_rows("Available remote versions", mgr.list_available(), |v| {
                    (&v.version, None)
                })
                .await?;
            }
            Self::Php(mgr) => {
                print_rows(
                    "Available remote channels (shivammathur/php-builder)",
                    mgr.list_available(),
                    |v| (&v.version, None),
                )
                .await?;
            }
            Self::Generic(mgr) => {
                let heading = format!("Available {canonical} versions ({})", mgr.description());
                print_rows(&heading, mgr.list_available(), |v| {
                    (&v.version, pre_label(v.prerelease))
                })
                .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static TEST_AVAILABLE_VERSIONS: std::cell::RefCell<Option<Box<dyn std::any::Any>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn take_test_available<T: 'static>() -> Option<Vec<T>> {
    TEST_AVAILABLE_VERSIONS.with(|slot| {
        slot.borrow_mut()
            .take()
            .and_then(|boxed| boxed.downcast::<Vec<T>>().ok())
            .map(|boxed| *boxed)
    })
}

async fn print_rows<T: 'static>(
    heading: &str,
    fetch: impl std::future::Future<Output = Result<Vec<T>>>,
    mut format_row: impl FnMut(&T) -> (&str, Option<String>),
) -> Result<()> {
    println!("{} {heading}:", style::informative("→"));
    let items = {
        #[cfg(test)]
        if let Some(mock) = take_test_available::<T>() {
            mock
        } else {
            fetch.await?
        }
        #[cfg(not(test))]
        {
            fetch.await?
        }
    };
    for item in items.iter().take(20) {
        let (label, meta) = format_row(item);
        ui::print_list_item(label, meta.as_deref());
    }
    Ok(())
}

/// Use an already-installed version, or install it first if missing.
/// Synchronous directory listing and activation run on a blocking worker so
/// tree hashing and advisory verification never block the async executor.
async fn install_or_use<M: ManagedRuntime + Send + Sync + 'static>(
    mgr: M,
    version: &str,
) -> Result<()> {
    let version_owned = version.to_string();
    let (mgr, already_used) = tokio::task::spawn_blocking(move || -> Result<(M, bool)> {
        let installed = mgr
            .list_installed()
            .context("Failed to list installed runtime versions")?;
        if installed.iter().any(|v| v == &version_owned) {
            mgr.use_version(&version_owned)?;
            Ok((mgr, true))
        } else {
            Ok((mgr, false))
        }
    })
    .await
    .context("Runtime selection worker failed")??;
    if !already_used {
        mgr.install(version).await?;
    }
    Ok(())
}

fn canonical_runtime_name(runtime: &str) -> Cow<'_, str> {
    if runtime.bytes().all(|b| !b.is_ascii_uppercase()) {
        return match runtime {
            "nodejs" => Cow::Borrowed("node"),
            "python3" => Cow::Borrowed("python"),
            "golang" => Cow::Borrowed("go"),
            "rustlang" => Cow::Borrowed("rust"),
            "jdk" | "openjdk" => Cow::Borrowed("java"),
            "bunjs" => Cow::Borrowed("bun"),
            "ziglang" => Cow::Borrowed("zig"),
            _ => Cow::Borrowed(runtime),
        };
    }
    let lower = runtime.to_ascii_lowercase();
    match lower.as_str() {
        "nodejs" => Cow::Borrowed("node"),
        "python3" => Cow::Borrowed("python"),
        "golang" => Cow::Borrowed("go"),
        "rustlang" => Cow::Borrowed("rust"),
        "jdk" | "openjdk" => Cow::Borrowed("java"),
        "bunjs" => Cow::Borrowed("bun"),
        "ziglang" => Cow::Borrowed("zig"),
        _ => Cow::Owned(lower),
    }
}

/// Validate and normalize a requested runtime version.
///
/// For runtimes that accept an optional leading `v` tag (all except `rust` and
/// `java`), strips a single leading `v` and rejects repeated `v`/`V` prefixes.
/// For `node`, also accepts `lts/<codename>` when `allow_node_lts` is true.
fn normalize_requested_version<'a>(
    runtime: &str,
    version: &'a str,
    allow_node_lts: bool,
) -> Result<&'a str> {
    // Check the component the manager receives as well as the original pin.
    // Removing the tag prefix can expose a reserved name or a path component.
    if !matches!(runtime, "rust" | "java") && version.starts_with('v') {
        let stripped = strip_version_prefix(version);
        anyhow::ensure!(
            !stripped.starts_with(['v', 'V']),
            "Invalid runtime version '{version}': repeated version prefix"
        );
        crate::core::security::validate_runtime_version(stripped)?;
        crate::core::security::validate_runtime_version(version)?;
        return Ok(stripped);
    }
    let check = if allow_node_lts && runtime == "node" {
        version.strip_prefix("lts/").unwrap_or(version)
    } else {
        version
    };
    crate::core::security::validate_runtime_version(check)?;
    Ok(version)
}

fn validate_requested_version(runtime: &str, version: &str) -> Result<()> {
    normalize_requested_version(runtime, version, true)?;
    Ok(())
}

fn is_managed_runtime(runtime: &str) -> bool {
    SUPPORTED_RUNTIMES.contains(&runtime)
        || crate::runtimes::tool_registry::is_registry_tool(runtime)
}

pub(crate) fn validate_restore_version(runtime: &str, version: &str) -> Result<()> {
    crate::core::security::validate_package_name(runtime)?;
    let runtime = canonical_runtime_name(runtime);
    anyhow::ensure!(
        is_managed_runtime(&runtime),
        "Unsupported runtime '{runtime}'"
    );
    validate_requested_version(&runtime, version)
}

pub async fn use_version(runtime: &str, version: Option<&str>) -> Result<()> {
    select_version(runtime, version, false).await
}

/// Restore saved state without refreshing an already-installed PHP channel.
/// Explicit `use` retains PHP's documented rolling-channel refresh behavior.
pub(crate) async fn restore_version(runtime: &str, version: &str) -> Result<()> {
    select_version(runtime, Some(version), true).await
}

async fn select_version(runtime: &str, version: Option<&str>, restoring: bool) -> Result<()> {
    crate::core::security::validate_package_name(runtime)?;
    let runtime = canonical_runtime_name(runtime);

    let version = if let Some(v) = version {
        v.to_string()
    } else {
        let active = crate::hooks::get_active_versions()?;
        let Some(v) = active.get(runtime.as_ref()) else {
            anyhow::bail!("No version specified and none detected in .tool-versions, .nvmrc, etc.");
        };
        println!(
            "{} Detected version {} from file",
            style::informative("→"),
            style::caution(v)
        );
        v.clone()
    };
    let normalized = normalize_requested_version(&runtime, &version, true)?;
    let Some(manager) = RuntimeDispatch::from_canonical(&runtime) else {
        anyhow::bail!(
            "Unsupported runtime '{runtime}'. Supported runtimes: {}",
            known_runtime_names().join(", ")
        );
    };
    crate::core::paths::ensure_data_dir().context("Failed to create runtime data directory")?;

    ui::print_header("OMG", &format!("Switching {runtime} to version {version}"));
    ui::print_spacer();

    manager.select(normalized, restoring).await?;

    crate::core::usage::track_runtime_switch(&runtime);
    Ok(())
}

/// Remove an installed runtime version. The version is required and must
/// not be the active one; removal deletes only that version's directory.
pub fn uninstall_version(runtime: &str, version: &str) -> Result<()> {
    crate::core::security::validate_package_name(runtime)?;
    let runtime = canonical_runtime_name(runtime);
    let normalized = normalize_requested_version(&runtime, version, false)?;
    let Some(manager) = RuntimeDispatch::from_canonical(&runtime) else {
        anyhow::bail!(
            "Unsupported runtime '{runtime}'. Supported runtimes: {}",
            known_runtime_names().join(", ")
        );
    };

    ui::print_header("OMG", &format!("Removing {runtime} version {version}"));
    ui::print_spacer();

    manager.uninstall(normalized)?;

    println!("{} Removed {runtime} {version}", style::positive("✓"));
    Ok(())
}

/// Read the local inventory without initializing a downloader.
fn native_version_info(
    runtime: &str,
) -> Option<(Cow<'_, str>, Result<Vec<String>>, Option<String>)> {
    let runtime = canonical_runtime_name(runtime);
    if !is_managed_runtime(&runtime) {
        return None;
    }
    let (installed, current) = crate::runtimes::installed_version_info(&runtime);
    Some((runtime, installed, current))
}

fn print_installed_versions(installed: Vec<String>, current: Option<&str>) {
    for v in installed {
        let meta = if current == Some(v.as_str()) {
            Some("(active)")
        } else {
            None
        };
        ui::print_list_item(&v, meta);
    }
}

fn remote_listing_command(runtime: &str) -> Option<String> {
    (runtime != "pi").then(|| format!("omg list {runtime} --available"))
}

fn print_listed_versions(
    runtime: &str,
    installed: Result<Vec<String>>,
    current: Option<&str>,
) -> Result<()> {
    let installed =
        installed.with_context(|| format!("Failed to list installed {runtime} versions"))?;
    if installed.is_empty() {
        if let Some(command) = remote_listing_command(runtime) {
            ui::print_info(format!(
                "No installed versions. Run `{command}` to see available versions."
            ));
        } else {
            ui::print_info("No installed versions. Use `omg use pi <exact-version>`.");
        }
    } else {
        print_installed_versions(installed, current);
    }
    Ok(())
}

/// Build one JSON object describing a runtime's installed versions.
fn runtime_versions_value(
    runtime: &str,
    installed: Result<Vec<String>>,
    current: Option<&str>,
) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "runtime": runtime,
        "current": current,
        "installed": installed
            .with_context(|| format!("Failed to list installed {runtime} versions"))?,
    }))
}

/// JSON entry for a natively supported runtime.
fn installed_json_entry(runtime: &str) -> Result<Option<serde_json::Value>> {
    let Some((canonical, installed, current)) = native_version_info(runtime) else {
        return Ok(None);
    };
    runtime_versions_value(&canonical, installed, current.as_deref()).map(Some)
}

/// JSON output for installed runtime versions.
fn list_installed_json(runtime: Option<&str>) -> Result<()> {
    if let Some(rt) = runtime {
        let Some(entry) = installed_json_entry(rt)? else {
            anyhow::bail!("Unsupported runtime '{rt}'");
        };
        println!("{}", serde_json::to_string_pretty(&entry)?);
        return Ok(());
    }

    let mut entries = Vec::with_capacity(known_runtime_names().len());
    for &rt in known_runtime_names() {
        let (installed, current) = crate::runtimes::installed_version_info(rt);
        entries.push(runtime_versions_value(rt, installed, current.as_deref())?);
    }
    println!("{}", serde_json::to_string_pretty(&entries)?);
    Ok(())
}

pub fn list_versions_sync(runtime: Option<&str>, json: bool) -> Result<()> {
    if json {
        return list_installed_json(runtime);
    }

    if let Some(rt) = runtime {
        ui::print_header("OMG", &format!("{rt} versions"));
        ui::print_spacer();
        let Some((canonical, installed, current)) = native_version_info(rt) else {
            anyhow::bail!("Unsupported runtime '{rt}'");
        };
        print_listed_versions(&canonical, installed, current.as_deref())?;
    } else {
        ui::print_header("OMG", "Installed runtime versions");
        ui::print_spacer();

        for &runtime in known_runtime_names() {
            let (installed, current) = crate::runtimes::installed_version_info(runtime);
            for version in
                installed.with_context(|| format!("Failed to list installed {runtime} versions"))?
            {
                let metadata = (current.as_deref() == Some(version.as_str())).then_some("(active)");
                ui::print_list_item(&format!("{runtime} {version}"), metadata);
            }
        }
    }

    ui::print_spacer();
    Ok(())
}

pub async fn list_versions(runtime: Option<&str>, available: bool, json: bool) -> Result<()> {
    if !available {
        return list_versions_sync(runtime, json);
    }

    if json {
        anyhow::bail!("--json is not supported together with --available");
    }

    let Some(rt) = runtime else {
        // Without a runtime argument, list the supported runtimes that can be
        // queried for remote releases instead of probing local installations.
        ui::print_header("OMG", "Available runtimes");
        ui::print_spacer();
        println!(
            "{} Specify a runtime to list remote releases (for example: `omg list node --available`):",
            style::informative("→")
        );
        for &name in known_runtime_names() {
            if let Some(command) = remote_listing_command(name) {
                ui::print_list_item(name, Some(&command));
            }
        }
        ui::print_spacer();
        return Ok(());
    };

    let canonical = canonical_runtime_name(rt);
    let Some(manager) = RuntimeDispatch::from_canonical(&canonical) else {
        anyhow::bail!("Unsupported runtime '{rt}'");
    };

    ui::print_header("OMG", &format!("{rt} versions"));
    ui::print_spacer();

    manager.print_available(&canonical).await?;

    ui::print_spacer();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{canonical_runtime_name, validate_requested_version};

    #[test]
    fn remote_listing_skips_pi_and_supports_registry_tools() {
        assert_eq!(super::remote_listing_command("pi"), None);
        assert_eq!(
            super::remote_listing_command("ripgrep").as_deref(),
            Some("omg list ripgrep --available")
        );
    }

    #[test]
    fn active_versions_snapshot_preserves_nearest_pins_and_rereads_changes()
    -> Result<(), anyhow::Error> {
        let root = tempfile::tempdir()?;
        let project = root.path().join("project");
        let data = root.path().join("data");
        std::fs::create_dir(&project)?;
        std::fs::write(
            root.path().join(".tool-versions"),
            "node 20.0.0\nrust 1.94.0\n",
        )?;
        let pins = project.join(".tool-versions");
        std::fs::write(&pins, "nodejs 22.0.0\ncobol 1.0.0\n")?;

        let first = super::active_versions_at(&project, &data)?;
        assert!(first.contains(&("node".into(), "22.0.0".into())));
        assert!(first.contains(&("rust".into(), "1.94.0".into())));
        assert!(!first.iter().any(|(runtime, _)| runtime == "cobol"));
        assert!(first.windows(2).all(|pair| pair[0].0 < pair[1].0));

        std::fs::write(&pins, "node 24.0.0\n")?;
        let second = super::active_versions_at(&project, &data)?;
        assert!(second.contains(&("node".into(), "24.0.0".into())));
        assert!(!second.contains(&("node".into(), "22.0.0".into())));
        Ok(())
    }

    #[test]
    fn active_versions_snapshot_refuses_malformed_current_configuration()
    -> Result<(), anyhow::Error> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("pyproject.toml"), "[project\n")?;
        assert!(super::active_versions_at(root.path(), &root.path().join("data")).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn active_versions_snapshot_uses_only_managed_fallback_links() -> Result<(), anyhow::Error> {
        let root = tempfile::tempdir()?;
        let project = root.path().join("project");
        let data = root.path().join("data");
        std::fs::create_dir(&project)?;
        std::fs::write(project.join(".tool-versions"), "node 24.0.0\n")?;
        for (runtime, version) in [("node", "22.0.0"), ("ripgrep", "14.1.0")] {
            let versions = data.join("versions").join(runtime);
            std::fs::create_dir_all(versions.join(version))?;
            crate::runtimes::common::mark_test_runtime_complete(&versions.join(version))?;
            std::os::unix::fs::symlink(version, versions.join("current"))?;
        }
        let go = data.join("versions/go");
        let outside = root.path().join("outside/1.24.0");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(go.join("1.24.0"))?;
        crate::runtimes::common::mark_test_runtime_complete(&go.join("1.24.0"))?;
        std::os::unix::fs::symlink(&outside, go.join("current"))?;

        let versions = super::active_versions_at(&project, &data)?;
        assert!(versions.contains(&("node".into(), "24.0.0".into())));
        assert!(!versions.contains(&("node".into(), "22.0.0".into())));
        assert!(versions.contains(&("ripgrep".into(), "14.1.0".into())));
        assert!(!versions.iter().any(|(runtime, _)| runtime == "go"));
        assert!(!versions.iter().any(|(runtime, _)| runtime == "zig"));
        Ok(())
    }

    #[test]
    fn prefixed_versions_cannot_hide_reserved_components() {
        for version in ["v", "v.", "v..", "vCuRrEnT", "v--help"] {
            assert!(validate_requested_version("node", version).is_err());
            assert!(super::validate_restore_version("golang", version).is_err());
            assert!(super::validate_restore_version("ripgrep", version).is_err());
        }
        assert!(validate_requested_version("node", "v22.0.0").is_ok());
    }

    #[test]
    fn node_lts_requests_do_not_relax_directory_validation() {
        assert!(validate_requested_version("node", "lts/iron").is_ok());
        assert!(validate_requested_version("node", "lts/jod").is_ok());
        assert!(validate_requested_version("node", "22.0.0").is_ok());
        for version in ["lts/", "lts/..", "lts/../../tmp", "lts/iron/extra"] {
            assert!(
                validate_requested_version("node", version).is_err(),
                "{version}"
            );
        }
        assert!(validate_requested_version("python", "lts/iron").is_err());
        assert!(crate::core::security::validate_runtime_version("lts/iron").is_err());
    }

    #[test]
    fn runtime_versions_value_is_valid_json_with_expected_fields() {
        let current = "20.10.0".to_string();
        let value = super::runtime_versions_value(
            "node",
            Ok(vec!["20.10.0".to_string(), "18.0.0".to_string()]),
            Some(current.as_str()),
        )
        .expect("version payload must serialize");
        assert_eq!(value["runtime"], "node");
        assert_eq!(value["current"], "20.10.0");
        assert_eq!(
            value["installed"].as_array().map(std::vec::Vec::len),
            Some(2)
        );
        assert_eq!(
            value,
            serde_json::json!({
                "runtime": "node",
                "current": "20.10.0",
                "installed": ["20.10.0", "18.0.0"],
            })
        );
        assert_eq!(
            super::runtime_versions_value("node", Ok(vec![]), None)
                .expect("empty version payload must serialize"),
            serde_json::json!({"runtime": "node", "current": null, "installed": []})
        );
        let error = super::runtime_versions_value(
            "node",
            Err(anyhow::anyhow!("literal fixture listing failure")),
            None,
        )
        .expect_err("listing failures must remain errors");
        assert_eq!(error.to_string(), "Failed to list installed node versions");
        assert_eq!(
            error.root_cause().to_string(),
            "literal fixture listing failure"
        );
    }

    #[test]
    fn installed_json_entry_rejects_unsupported_runtimes() {
        let entry = super::installed_json_entry("cobol").expect("probe must succeed");
        assert!(entry.is_none(), "unsupported runtimes have no JSON entry");
    }

    #[test]
    fn installed_json_entry_covers_newly_supported_erlang() {
        // Erlang graduated from unsupported (previous assertion above used
        // it as the example) to a native manager: it must resolve to an
        // entry, empty when nothing is installed.
        let entry = super::installed_json_entry("erlang").expect("probe must succeed");
        assert!(entry.is_some(), "native runtimes need a JSON entry");
    }

    #[test]
    fn runtime_aliases_normalize_before_dispatch() {
        for (alias, canonical) in [
            ("NodeJS", "node"),
            ("python3", "python"),
            ("GOLANG", "go"),
            ("rustlang", "rust"),
            ("jdk", "java"),
            ("openjdk", "java"),
            ("bunjs", "bun"),
        ] {
            assert_eq!(canonical_runtime_name(alias), canonical);
        }
    }

    #[test]
    fn unsupported_runtime_names_are_preserved_for_diagnostics() {
        assert_eq!(canonical_runtime_name("Erlang"), "erlang");
        assert_eq!(canonical_runtime_name("deno"), "deno");
        assert_eq!(canonical_runtime_name("COBOL"), "cobol");
        assert_eq!(canonical_runtime_name("Acme-Tool"), "acme-tool");
    }

    #[test]
    fn known_runtimes_covers_fourteen_natives_plus_fifty_four_registry_tools() {
        let runtimes = super::known_runtimes().expect("runtime list must build");
        assert_eq!(
            runtimes.len(),
            68,
            "14 natives + 54 registry tools: {runtimes:?}"
        );
        for name in [
            "node",
            "zig",
            "dotnet",
            "erlang",
            "php",
            "swift",
            "ripgrep",
            "kustomize",
            "kotlin",
            "scala",
            "elixir",
            "ghcup",
        ] {
            assert!(
                runtimes.iter().any(|runtime| runtime == name),
                "{name} is known"
            );
        }
        let expected: Vec<String> = [
            "actionlint",
            "bat",
            "bun",
            "consul",
            "delta",
            "delve",
            "deno",
            "dive",
            "dotnet",
            "duf",
            "dust",
            "elixir",
            "erlang",
            "eza",
            "fd",
            "fnm",
            "fzf",
            "gh",
            "ghcup",
            "glow",
            "go",
            "golangci-lint",
            "hadolint",
            "helix",
            "helm",
            "hyperfine",
            "java",
            "jq",
            "just",
            "k9s",
            "kind",
            "kotlin",
            "kustomize",
            "lazydocker",
            "lazygit",
            "minikube",
            "neovim",
            "node",
            "opentofu",
            "packer",
            "pandoc",
            "php",
            "pi",
            "procs",
            "protoc",
            "python",
            "ripgrep",
            "ruby",
            "ruff",
            "rust",
            "scala",
            "shellcheck",
            "shfmt",
            "skaffold",
            "starship",
            "stylua",
            "swift",
            "task",
            "terraform",
            "terragrunt",
            "tilt",
            "tokei",
            "uv",
            "vault",
            "yq",
            "zellij",
            "zig",
            "zoxide",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(runtimes, expected, "complete runtime membership and order");
    }

    #[test]
    fn registry_tools_reach_generic_uninstall_dispatch() {
        // Mirrors the e2e dispatch contract: a registry tool must reach its
        // uninstall implementation ("not installed") rather than fail as an
        // unsupported runtime.
        let error = super::uninstall_version("ripgrep", "999.999.999")
            .expect_err("missing version must fail");
        assert!(
            error.to_string().contains("not installed"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn registry_tools_have_version_info_dispatch() {
        // Uninstalled registry tools still resolve to a (empty) version entry.
        let entry = super::installed_json_entry("ripgrep").expect("probe must succeed");
        assert!(entry.is_some(), "registry tools need a JSON entry");
    }

    #[test]
    fn print_listed_versions_handles_empty_pi_runtime() {
        super::print_listed_versions("pi", Ok(Vec::new()), None)
            .expect("empty pi listing must succeed");
    }

    #[test]
    fn normalize_requested_version_unifies_prefix_and_lts_rules() {
        assert_eq!(
            super::normalize_requested_version("node", "v20.10.0", true)
                .expect("node v-prefixed version"),
            "20.10.0"
        );
        assert_eq!(
            super::normalize_requested_version("node", "v20.10.0", false)
                .expect("node uninstall v-prefixed version"),
            "20.10.0"
        );
        assert!(super::normalize_requested_version("node", "vv20.10.0", true).is_err());
        assert!(super::normalize_requested_version("node", "vV20.10.0", false).is_err());
        assert_eq!(
            super::normalize_requested_version("rust", "1.80.0", false).expect("rust version"),
            "1.80.0"
        );
        assert_eq!(
            super::normalize_requested_version("java", "21", false).expect("java version"),
            "21"
        );
        assert_eq!(
            super::normalize_requested_version("node", "lts/iron", true).expect("node lts alias"),
            "lts/iron"
        );
        assert!(super::normalize_requested_version("node", "lts/iron", false).is_err());
    }

    #[test]
    fn runtime_dispatch_and_list_versions_reject_unsupported_runtimes() {
        assert!(super::RuntimeDispatch::from_canonical("node").is_some());
        assert!(super::RuntimeDispatch::from_canonical("ripgrep").is_some());
        assert!(super::RuntimeDispatch::from_canonical("cobol").is_none());

        let err = super::list_versions_sync(Some("cobol"), false)
            .expect_err("unsupported runtime must fail");
        assert!(err.to_string().contains("Unsupported runtime 'cobol'"));
    }

    struct AvailableTestGuard;

    impl AvailableTestGuard {
        fn with<T: 'static>(items: Vec<T>) -> Self {
            super::TEST_AVAILABLE_VERSIONS.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(items));
            });
            Self
        }
    }

    impl Drop for AvailableTestGuard {
        fn drop(&mut self) {
            super::TEST_AVAILABLE_VERSIONS.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn php_select_non_restoring_dispatches_to_install_offline() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(data_dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                (
                    "OMG_PHP_DISTRO",
                    Some(std::ffi::OsStr::new("invalid-test-distro")),
                ),
            ],
            || {
                let dispatch = super::RuntimeDispatch::from_canonical("php").expect("php dispatch");
                let err = rt
                    .block_on(dispatch.select("8.99", false))
                    .expect_err("invalid php distro must fail offline");
                assert!(!err.to_string().is_empty());
            },
        );
    }

    #[tokio::test]
    async fn print_available_covers_all_runtime_variants_offline() {
        use crate::runtimes::common::ReleaseVersion;

        super::print_rows(
            "Direct test rows",
            async { Ok(vec!["1.0.0".to_string()]) },
            |v| (v.as_str(), None),
        )
        .await
        .expect("direct print_rows");

        let node_versions: Vec<crate::runtimes::node::NodeVersion> = serde_json::from_str(
            r#"[{"version":"v20.10.0","lts":"Iron"},{"version":"v21.0.0","lts":false}]"#,
        )
        .expect("node versions");
        {
            let _guard = AvailableTestGuard::with(node_versions);
            super::RuntimeDispatch::from_canonical("node")
                .expect("node")
                .print_available("node")
                .await
                .expect("node available");
        }

        let release_versions = || {
            vec![
                ReleaseVersion {
                    version: "1.0.0".to_string(),
                    prerelease: false,
                },
                ReleaseVersion {
                    version: "1.1.0-rc1".to_string(),
                    prerelease: true,
                },
            ]
        };

        for runtime in ["python", "bun", "deno", "dotnet", "swift", "php", "ripgrep"] {
            let _guard = AvailableTestGuard::with(release_versions());
            super::RuntimeDispatch::from_canonical(runtime)
                .expect(runtime)
                .print_available(runtime)
                .await
                .expect(runtime);
        }

        {
            let _guard = AvailableTestGuard::with(vec![crate::runtimes::rust::RustVersion {
                version: "1.80.0".to_string(),
                channel: "stable".to_string(),
            }]);
            super::RuntimeDispatch::from_canonical("rust")
                .expect("rust")
                .print_available("rust")
                .await
                .expect("rust available");
        }

        let go_versions: Vec<crate::runtimes::go::GoVersion> = serde_json::from_str(
            r#"[{"version":"go1.22.0","stable":true},{"version":"go1.23rc1","stable":false}]"#,
        )
        .expect("go versions");
        {
            let _guard = AvailableTestGuard::with(go_versions);
            super::RuntimeDispatch::from_canonical("go")
                .expect("go")
                .print_available("go")
                .await
                .expect("go available");
        }

        {
            let _guard = AvailableTestGuard::with(vec![crate::runtimes::ruby::RubyVersion {
                version: "3.3.0".to_string(),
                prerelease: false,
            }]);
            super::RuntimeDispatch::from_canonical("ruby")
                .expect("ruby")
                .print_available("ruby")
                .await
                .expect("ruby available");
        }

        {
            let _guard = AvailableTestGuard::with(vec![
                crate::runtimes::java::JavaVersion {
                    version: "21".to_string(),
                    lts: true,
                },
                crate::runtimes::java::JavaVersion {
                    version: "22".to_string(),
                    lts: false,
                },
            ]);
            super::RuntimeDispatch::from_canonical("java")
                .expect("java")
                .print_available("java")
                .await
                .expect("java available");
        }

        let pi_err = super::RuntimeDispatch::from_canonical("pi")
            .expect("pi")
            .print_available("pi")
            .await
            .expect_err("pi remote listing unsupported");
        assert!(pi_err.to_string().contains("not yet supported"));

        {
            let _guard = AvailableTestGuard::with(vec![crate::runtimes::zig::ZigVersion {
                version: "0.13.0".to_string(),
                prerelease: false,
            }]);
            super::RuntimeDispatch::from_canonical("zig")
                .expect("zig")
                .print_available("zig")
                .await
                .expect("zig available");
        }

        {
            let _guard = AvailableTestGuard::with(vec![crate::runtimes::erlang::OtpVersion {
                version: "27.0".to_string(),
                checksum: "0".repeat(64),
            }]);
            super::RuntimeDispatch::from_canonical("erlang")
                .expect("erlang")
                .print_available("erlang")
                .await
                .expect("erlang available");
        }
    }
}
