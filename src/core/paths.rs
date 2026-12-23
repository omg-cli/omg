//! Shared filesystem paths.
//!
//! Pacman root/db paths honor in-process test overrides, but only in test and
//! debug builds: the override machinery is compiled out of release binaries so
//! production path resolution cannot be redirected at runtime.

use std::path::PathBuf;
#[cfg(unix)]
use std::path::{Component, Path};
#[cfg(any(test, debug_assertions))]
use std::sync::OnceLock;
#[cfg(any(test, debug_assertions))]
use std::sync::RwLock;

#[cfg(any(test, debug_assertions))]
#[derive(Default, Debug)]
struct PathOverrides {
    pacman_root: Option<PathBuf>,
    pacman_db_dir: Option<PathBuf>,
}

#[cfg(any(test, debug_assertions))]
static OVERRIDES: OnceLock<RwLock<PathOverrides>> = OnceLock::new();

#[cfg(any(test, debug_assertions))]
#[inline]
fn get_overrides() -> &'static RwLock<PathOverrides> {
    OVERRIDES.get_or_init(|| RwLock::new(PathOverrides::default()))
}

/// Set pacman path overrides for testing. Safe and thread-safe.
///
/// Only available in test and debug builds (`cfg(any(test, debug_assertions))`);
/// release binaries ship without this API.
#[cfg(any(test, debug_assertions))]
pub fn set_test_overrides(root: Option<PathBuf>, db_dir: Option<PathBuf>) {
    let mut guard = get_overrides()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.pacman_root = root;
    guard.pacman_db_dir = db_dir;
}

/// Reset all path overrides. Test/debug builds only; see [`set_test_overrides`].
#[cfg(any(test, debug_assertions))]
pub fn reset_test_overrides() {
    let mut guard = get_overrides()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = PathOverrides::default();
}

#[inline]
fn env_path(var: &str) -> Option<PathBuf> {
    // Direct sudo and library callers do not pass through the child-env scrub.
    // A root process must never take a state or configuration location from the
    // caller: every pacman override and every OMG state/config/socket override
    // is ignored so an inherited variable cannot redirect the policy, the
    // configuration, the caches, or the daemon socket of a root child
    // (csf_640a559599992bb4a020f8d2).
    if crate::core::is_root() && is_root_protected_env(var) {
        return None;
    }
    std::env::var_os(var)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Environment variables that may never select a root process's state location.
///
/// Kept next to [`env_path`] so a new override cannot be added without deciding
/// whether root is allowed to honour it.
fn is_root_protected_env(var: &str) -> bool {
    var.starts_with("OMG_PACMAN_")
        || matches!(
            var,
            "OMG_CONFIG_DIR"
                | "OMG_DATA_DIR"
                | "OMG_CACHE_DIR"
                | "OMG_DAEMON_DATA_DIR"
                | "OMG_SOCKET_PATH"
                | "XDG_RUNTIME_DIR"
        )
}

#[inline]
fn fallback_home_dir() -> PathBuf {
    // Never make persistent application state depend on the caller's current
    // directory. `/var/empty` is intentionally non-user-writable on Unix, so
    // an environment with no resolvable home fails explicitly instead of
    // scattering relative `.omg` directories through arbitrary projects.
    home::home_dir().unwrap_or_else(|| PathBuf::from("/var/empty"))
}

/// System-wide root configuration directory used when running as root without
/// a validated invoking user (`SUDO_USER`/`DOAS_USER`). Root must never read
/// caller-controlled `XDG_CONFIG_HOME` or `HOME`.
pub const ROOT_CONFIG_DIR: &str = "/etc/omg";

fn read_utf8_env(var: &str) -> anyhow::Result<Option<String>> {
    match std::env::var_os(var) {
        None => Ok(None),
        Some(value) => value
            .into_string()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("{var} is not valid UTF-8")),
    }
}

fn resolve_config_dir_with(
    is_root: bool,
    root_debug_override: Option<PathBuf>,
    env_config_dir: Option<PathBuf>,
    xdg_config_dir: Option<PathBuf>,
    sudo_user: anyhow::Result<Option<String>>,
    doas_user: anyhow::Result<Option<String>>,
    lookup: impl FnOnce(&str) -> Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    if is_root {
        if let Some(dir) = root_debug_override {
            return Ok(dir);
        }
        let sudo = sudo_user?;
        let doas = doas_user?;
        let Some(user) =
            crate::core::privilege::resolve_invoking_user(sudo.as_deref(), doas.as_deref())?
        else {
            return Ok(PathBuf::from(ROOT_CONFIG_DIR));
        };
        let home = lookup(user)
            .ok_or_else(|| anyhow::anyhow!("Invoking account '{user}' does not exist"))?;
        return Ok(home.join(".config/omg"));
    }
    if let Some(dir) = env_config_dir {
        if dir.is_absolute() {
            return Ok(dir);
        }
        tracing::warn!(
            "Ignoring relative OMG_CONFIG_DIR: must be an absolute path; using defaults"
        );
    }
    Ok(xdg_config_dir.map_or_else(
        || fallback_home_dir().join(".config/omg"),
        |d| d.join("omg"),
    ))
}

#[cfg(test)]
fn elevated_home_from_lookup(
    sudo_user: Option<&str>,
    doas_user: Option<&str>,
    lookup: impl FnOnce(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let user = crate::core::privilege::resolve_invoking_user(sudo_user, doas_user)
        .ok()
        .flatten()?;
    lookup(user)
}

/// Effective-user data directory. Root state is separate from caller-owned history.
/// Unprivileged processes retain their existing XDG data dir/omg or ~/.omg.
#[must_use]
pub fn data_dir() -> PathBuf {
    if crate::core::is_root() {
        // Debug-only CLI fixtures explicitly opt into an isolated data
        // directory. Native fixtures use the real package backend; the
        // separate test-mode switch selects a synthetic backend.
        if test_mode() || native_test_data_dir_enabled() {
            let path = std::env::var_os("OMG_DATA_DIR")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .expect("root debug fixture requires an isolated OMG_DATA_DIR");
            #[cfg(unix)]
            assert!(
                trusted_root_test_data_dir(&path),
                "root debug fixture requires a root-owned protected temporary OMG_DATA_DIR"
            );
            #[cfg(not(unix))]
            assert!(
                path.is_absolute(),
                "debug fixture requires an absolute OMG_DATA_DIR"
            );
            return path;
        }
        return PathBuf::from("/var/lib/omg");
    }
    env_path("OMG_DATA_DIR").unwrap_or_else(|| {
        dirs::data_dir().map_or_else(|| fallback_home_dir().join(".omg"), |d| d.join("omg"))
    })
}

/// Root debug fixtures may write only below a protected directory they own in
/// the system temporary tree. An env-controlled test switch alone must not
/// redirect privileged state to an arbitrary path or a symlink.
#[cfg(unix)]
fn trusted_root_test_data_dir(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Some((base, relative)) = [Path::new("/tmp"), Path::new("/var/tmp")]
        .into_iter()
        .find_map(|base| {
            path.strip_prefix(base)
                .ok()
                .map(|relative| (base, relative))
        })
    else {
        return false;
    };
    let Ok(base_metadata) = std::fs::symlink_metadata(base) else {
        return false;
    };
    if !base_metadata.file_type().is_dir()
        || base_metadata.uid() != 0
        || base_metadata.mode() & 0o1000 == 0
    {
        return false;
    }

    let mut current = base.to_path_buf();
    let mut saw_child = false;
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return false;
        }
        current.push(component);
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return false;
        }
        saw_child = true;
    }
    saw_child
}

/// Create missing data directories privately without changing existing permissions.
/// Path lookup remains side-effect free; state writers opt into creation.
pub fn ensure_data_dir() -> std::io::Result<PathBuf> {
    let path = data_dir();
    create_private_data_directory(&path)?;
    Ok(path)
}

pub(crate) fn create_private_data_directory(path: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Resolve a binary shipped next to the running executable.
///
/// Returns `None` when no sibling file exists, so callers fall back to
/// PATH lookup. One helper so every launcher agrees on existence
/// semantics (`is_file`).
#[must_use]
pub fn sibling_binary(name: &str) -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .filter(|path| path.is_file())
}

/// Daemon data directory. Root daemons use the system data directory.
/// Unprivileged daemons retain the XDG location or existing fallback.
#[must_use]
pub fn daemon_data_dir() -> PathBuf {
    if crate::core::is_root() {
        return data_dir();
    }
    env_path("OMG_DAEMON_DATA_DIR").unwrap_or_else(|| {
        dirs::data_dir().map_or_else(|| PathBuf::from("/var/lib/omg"), |d| d.join("omg"))
    })
}

/// In debug/test builds ONLY, allow isolated root fixtures that explicitly opt
/// into `OMG_TEST_MODE=1` or `OMG_NATIVE_TEST_DATA_DIR=1` to redirect
/// `OMG_CONFIG_DIR` inside `/tmp` or `/var/tmp` (mirroring `data_dir()`).
/// Compiled out of release binaries and NEVER reads `XDG_CONFIG_HOME` or `HOME`.
fn root_debug_config_override() -> Option<PathBuf> {
    if !(test_mode() || native_test_data_dir_enabled()) {
        return None;
    }
    let path = std::env::var_os("OMG_CONFIG_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)?;
    let in_tmp = path.starts_with("/tmp") || path.starts_with("/var/tmp");
    (path.is_absolute() && in_tmp).then_some(path)
}

fn lookup_account_home(user: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        nix::unistd::User::from_name(user)
            .ok()
            .flatten()
            .map(|entry| entry.dir)
    }
    #[cfg(not(unix))]
    {
        let _ = user;
        None
    }
}

/// Checked config directory resolution.
///
/// When running as root, never honors `OMG_CONFIG_DIR`, `XDG_CONFIG_HOME`, or
/// `HOME`: resolves the validated `SUDO_USER`/`DOAS_USER` home directory from
/// the system account database, defaults to [`ROOT_CONFIG_DIR`] (`/etc/omg`)
/// when invoked directly as root (`su`, `pkexec`, `run0`, root shell), and
/// fails closed if `SUDO_USER`/`DOAS_USER` is malformed, conflicting, or absent
/// from the system account database.
pub(crate) fn trusted_config_dir() -> anyhow::Result<PathBuf> {
    let is_root = crate::core::is_root();
    let root_debug_override = is_root.then(root_debug_config_override).flatten();
    let env_config_dir = (!is_root).then(|| env_path("OMG_CONFIG_DIR")).flatten();
    let sudo_user = if is_root {
        read_utf8_env("SUDO_USER")
    } else {
        Ok(None)
    };
    let doas_user = if is_root {
        read_utf8_env("DOAS_USER")
    } else {
        Ok(None)
    };
    resolve_config_dir_with(
        is_root,
        root_debug_override,
        env_config_dir,
        (!is_root).then(dirs::config_dir).flatten(),
        sudo_user,
        doas_user,
        lookup_account_home,
    )
}

/// Config directory (default: `/etc/omg` for root without `SUDO_USER`/`DOAS_USER`,
/// otherwise XDG config dir/omg or ~/.config/omg).
///
/// A relative `OMG_CONFIG_DIR` is rejected (warn + default fallback), mirroring
/// the absolute-path requirement enforced by `pacman_root_result`: persistent
/// state must never depend on the caller's current directory.
/// When running as root, caller-controlled `XDG_CONFIG_HOME` and `HOME` are
/// never consulted; any identity-resolution failure defaults to `/etc/omg`.
#[must_use]
pub fn config_dir() -> PathBuf {
    trusted_config_dir().unwrap_or_else(|_| PathBuf::from(ROOT_CONFIG_DIR))
}

/// Effective-user cache directory. Root does not consume the invoking user's cache.
/// Unprivileged processes retain their XDG cache dir/omg or ~/.cache/omg.
#[must_use]
pub fn cache_dir() -> PathBuf {
    if crate::core::is_root() {
        return PathBuf::from("/var/cache/omg");
    }
    env_path("OMG_CACHE_DIR").unwrap_or_else(|| {
        dirs::cache_dir().map_or_else(|| fallback_home_dir().join(".cache/omg"), |d| d.join("omg"))
    })
}

#[cfg(any(test, debug_assertions))]
fn overridden_pacman_root() -> Option<PathBuf> {
    let guard = get_overrides()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.pacman_root.clone()
}

#[cfg(any(test, debug_assertions))]
fn overridden_pacman_db_dir() -> Option<PathBuf> {
    let guard = get_overrides()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.pacman_db_dir.clone()
}

/// Whether the pacman root was redirected via a test override or an explicit,
/// non-empty `OMG_PACMAN_ROOT`. When set, pacman.conf `CacheDir` resolution is
/// skipped so harness runs stay self-contained.
///
/// Arch-only: the sole caller (`pacman_cache_dirs_result`) is arch-gated.
#[cfg(feature = "arch")]
fn pacman_root_overridden() -> bool {
    #[cfg(any(test, debug_assertions))]
    if overridden_pacman_root().is_some() {
        return true;
    }
    env_path("OMG_PACMAN_ROOT").is_some()
}

/// Pacman root directory (default: /). Honors [`set_test_overrides`] in test
/// and debug builds only.
#[must_use]
pub fn pacman_root() -> PathBuf {
    #[cfg(any(test, debug_assertions))]
    if let Some(root) = overridden_pacman_root() {
        return root;
    }
    env_path("OMG_PACMAN_ROOT").unwrap_or_else(|| PathBuf::from("/"))
}

#[cfg(feature = "arch")]
fn require_absolute_pacman_path(path: PathBuf, setting: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        path.is_absolute(),
        "{setting} must be an absolute path: {}",
        path.display()
    );
    Ok(path)
}

/// Resolve pacman's root using test override, explicit environment, then
/// pacman.conf precedence. Unlike [`pacman_root`], configuration errors are
/// surfaced instead of silently selecting the host root.
#[cfg(feature = "arch")]
pub fn pacman_root_result() -> anyhow::Result<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    if let Some(root) = overridden_pacman_root() {
        return require_absolute_pacman_path(root, "pacman root override");
    }
    if let Some(root) = env_path("OMG_PACMAN_ROOT") {
        return require_absolute_pacman_path(root, "OMG_PACMAN_ROOT");
    }
    let config = crate::core::pacman_conf::PacmanConfig::parse(pacman_conf_path())?;
    require_absolute_pacman_path(
        config
            .root_dir
            .map_or_else(|| PathBuf::from("/"), PathBuf::from),
        "RootDir",
    )
}

fn pacman_env_dir(name: &str, require_root_owned: bool) -> Option<PathBuf> {
    let path = env_path(name)?;
    #[cfg(not(unix))]
    let _ = require_root_owned;
    #[cfg(unix)]
    if require_root_owned {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_dir()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o022 == 0 =>
            {
                return Some(path);
            }
            _ => {
                tracing::warn!(
                    "Ignoring {name} {}: privileged pacman directories must be real, root-owned directories that are not group/world-writable",
                    path.display()
                );
                return None;
            }
        }
    }
    Some(path)
}

/// Pacman database directory (default: /var/lib/pacman). Honors
/// [`set_test_overrides`] in test and debug builds only.
#[must_use]
pub fn pacman_db_dir() -> PathBuf {
    #[cfg(any(test, debug_assertions))]
    if let Some(db) = overridden_pacman_db_dir() {
        return db;
    }
    pacman_env_dir("OMG_PACMAN_DB_DIR", crate::core::privilege::is_root())
        .unwrap_or_else(|| pacman_root().join("var/lib/pacman"))
}

/// Resolve pacman's database path using test override, explicit environment,
/// then pacman.conf. A configured RootDir relocates the default DBPath exactly
/// as pacman's `setdefaults` does.
#[cfg(feature = "arch")]
pub fn pacman_db_dir_result() -> anyhow::Result<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    if let Some(db) = overridden_pacman_db_dir() {
        return require_absolute_pacman_path(db, "pacman database override");
    }
    if let Some(db) = pacman_env_dir("OMG_PACMAN_DB_DIR", crate::core::privilege::is_root()) {
        return require_absolute_pacman_path(db, "OMG_PACMAN_DB_DIR");
    }

    let config = crate::core::pacman_conf::PacmanConfig::parse(pacman_conf_path())?;
    if let Some(db) = config.db_path {
        return require_absolute_pacman_path(PathBuf::from(db), "DBPath");
    }
    #[cfg(any(test, debug_assertions))]
    if let Some(root) = overridden_pacman_root() {
        return Ok(
            require_absolute_pacman_path(root, "pacman root override")?.join("var/lib/pacman")
        );
    }
    let root = if let Some(root) = env_path("OMG_PACMAN_ROOT") {
        require_absolute_pacman_path(root, "OMG_PACMAN_ROOT")?
    } else {
        require_absolute_pacman_path(
            config
                .root_dir
                .map_or_else(|| PathBuf::from("/"), PathBuf::from),
            "RootDir",
        )?
    };
    Ok(root.join("var/lib/pacman"))
}

/// Pacman sync database directory (default: /var/lib/pacman/sync).
#[cfg(test)]
#[must_use]
pub fn pacman_sync_dir() -> PathBuf {
    pacman_env_dir("OMG_PACMAN_SYNC_DIR", crate::core::privilege::is_root())
        .unwrap_or_else(|| pacman_db_dir().join("sync"))
}

#[cfg(feature = "arch")]
pub fn pacman_sync_dir_result() -> anyhow::Result<PathBuf> {
    if let Some(sync) = pacman_env_dir("OMG_PACMAN_SYNC_DIR", crate::core::privilege::is_root()) {
        return require_absolute_pacman_path(sync, "OMG_PACMAN_SYNC_DIR");
    }
    Ok(pacman_db_dir_result()?.join("sync"))
}

/// Pacman local database directory (default: /var/lib/pacman/local).
#[must_use]
pub fn pacman_local_dir() -> PathBuf {
    pacman_env_dir("OMG_PACMAN_LOCAL_DIR", crate::core::privilege::is_root())
        .unwrap_or_else(|| pacman_db_dir().join("local"))
}

#[cfg(feature = "arch")]
pub fn pacman_local_dir_result() -> anyhow::Result<PathBuf> {
    if let Some(local) = pacman_env_dir("OMG_PACMAN_LOCAL_DIR", crate::core::privilege::is_root()) {
        return require_absolute_pacman_path(local, "OMG_PACMAN_LOCAL_DIR");
    }
    Ok(pacman_db_dir_result()?.join("local"))
}

#[cfg(feature = "arch")]
pub fn pacman_cache_dirs_result() -> anyhow::Result<Vec<PathBuf>> {
    if let Some(cache_dir) = pacman_env_dir("OMG_PACMAN_CACHE_DIR", true) {
        return Ok(vec![require_absolute_pacman_path(
            cache_dir,
            "OMG_PACMAN_CACHE_DIR",
        )?]);
    }

    let root = pacman_root_result()?;
    if !pacman_root_overridden() {
        let config = crate::core::pacman_conf::PacmanConfig::parse(pacman_conf_path())?;
        if !config.cache_dirs.is_empty() {
            return Ok(config
                .cache_dirs
                .into_iter()
                .map(PathBuf::from)
                .map(|path| {
                    if path.is_absolute() {
                        path
                    } else {
                        root.join(path)
                    }
                })
                .collect());
        }
    }
    Ok(vec![root.join("var/cache/pacman/pkg")])
}

/// Pacman cache root directory (default: /var/cache/pacman).
#[must_use]
pub fn pacman_cache_root_dir() -> PathBuf {
    env_path("OMG_PACMAN_CACHE_ROOT_DIR").unwrap_or_else(|| pacman_root().join("var/cache/pacman"))
}

#[cfg(feature = "arch")]
pub fn pacman_cache_root_dir_result() -> anyhow::Result<PathBuf> {
    if let Some(root) = env_path("OMG_PACMAN_CACHE_ROOT_DIR") {
        return require_absolute_pacman_path(root, "OMG_PACMAN_CACHE_ROOT_DIR");
    }
    Ok(pacman_root_result()?.join("var/cache/pacman"))
}

/// Pacman mirrorlist path (default: /etc/pacman.d/mirrorlist).
#[must_use]
pub fn pacman_mirrorlist_path() -> PathBuf {
    env_path("OMG_PACMAN_MIRRORLIST").unwrap_or_else(|| PathBuf::from("/etc/pacman.d/mirrorlist"))
}

/// Pacman configuration file path (default: /etc/pacman.conf).
#[must_use]
pub fn pacman_conf_path() -> PathBuf {
    env_path("OMG_PACMAN_CONF").unwrap_or_else(|| PathBuf::from("/etc/pacman.conf"))
}

/// Daemon socket path.
///
/// Falls back to a UID-specific private directory instead of the shared `/tmp`
/// namespace. The daemon must call [`prepare_socket_parent`] before binding;
/// clients call [`validate_socket_parent`] before connecting.
#[must_use]
pub fn socket_path() -> PathBuf {
    env_path("OMG_SOCKET_PATH").unwrap_or_else(|| {
        env_path("XDG_RUNTIME_DIR")
            .filter(|dir| dir.is_absolute())
            .map_or_else(platform_socket_path, |dir| dir.join("omg.sock"))
    })
}

#[cfg(unix)]
fn platform_socket_path() -> PathBuf {
    let uid = rustix::process::getuid().as_raw();
    let system_runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    if system_runtime_dir.is_dir() {
        system_runtime_dir.join("omg.sock")
    } else {
        uid_temp_socket_path(uid)
    }
}

#[cfg(unix)]
fn uid_temp_socket_path(uid: u32) -> PathBuf {
    uid_temp_socket_path_in(uid, std::path::Path::new("/tmp"))
}

#[cfg(unix)]
fn uid_temp_socket_path_in(uid: u32, root: &std::path::Path) -> PathBuf {
    let fallback = root.join(format!("omg-{uid}"));
    // Sticky /tmp lets any local user pre-create our fallback directory
    // (macOS always lands here; minimal Linux without logind too). The
    // parent validation below would then fail every daemon start until
    // someone manually removes it, so divert to a directory only this user
    // can create. Deterministic, so daemon and client agree without talking.
    let socket = fallback.join("omg.sock");
    match validate_socket_parent(&socket) {
        Ok(()) => socket,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => socket,
        Err(_) => home_fallback_socket_path(),
    }
}

/// Runtime socket under the user's own data dir, used only when the shared
/// /tmp fallback is unusable (squatted or wrongly permissioned).
#[cfg(unix)]
fn home_fallback_socket_path() -> PathBuf {
    data_dir().join("run").join("omg.sock")
}

#[cfg(not(unix))]
fn platform_socket_path() -> PathBuf {
    PathBuf::from("omg.sock")
}

/// Validate that the parent directory of `socket_path` is safe to connect to.
///
/// The directory must be a real directory (not a symlink), owned by the current
/// uid, and not group/world accessible. Clients MUST call this before
/// connecting; daemons must have called [`prepare_socket_parent`] before binding.
///
/// # Errors
/// Returns `PermissionDenied` for symlinked, foreign-owned, or group/world
/// accessible parents, and `InvalidInput` when the socket path has no parent.
#[cfg(unix)]
pub fn validate_socket_parent(socket_path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let parent = socket_path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "daemon socket path must have a parent directory",
        )
    })?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "daemon runtime path is not a real directory: {}",
                parent.display()
            ),
        ));
    }

    let expected_uid = rustix::process::getuid().as_raw();
    if metadata.uid() != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("daemon runtime directory is not owned by uid {expected_uid}"),
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "daemon runtime directory must not be group/world accessible: {}",
                parent.display()
            ),
        ));
    }
    // A private leaf does not help when another uid can rename an ancestor.
    // Validate every symlink expansion, not just the final canonical path:
    // intermediate target directories can otherwise hide an attacker owner.
    validate_socket_ancestor_chain(&std::path::absolute(parent)?, expected_uid, 0)
}

#[cfg(unix)]
fn validate_socket_ancestor_chain(
    path: &std::path::Path,
    expected_uid: u32,
    depth: usize,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if depth > 40 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many runtime directory symlinks",
        ));
    }
    for ancestor in path.ancestors() {
        let entry = std::fs::symlink_metadata(ancestor)?;
        let trusted_owner = entry.uid() == expected_uid || entry.uid() == 0;
        let mode = entry.mode();
        let protected_directory = entry.is_dir() && (mode & 0o022 == 0 || mode & 0o1000 != 0);
        if !trusted_owner || !(entry.file_type().is_symlink() || protected_directory) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "daemon runtime ancestor can be replaced by another user: {}",
                    ancestor.display()
                ),
            ));
        }
        if entry.file_type().is_symlink() {
            let target = std::fs::read_link(ancestor)?;
            let target = if target.is_absolute() {
                target
            } else {
                ancestor
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("/"))
                    .join(target)
            };
            validate_socket_ancestor_chain(&target, expected_uid, depth + 1)?;
        }
    }
    Ok(())
}

/// Create the parent directory of `socket_path` (mode `0700`) if missing and
/// validate it with [`validate_socket_parent`]. The daemon MUST call this
/// before binding the socket.
///
/// # Errors
/// Propagates I/O errors from directory creation and permission setup, plus
/// every [`validate_socket_parent`] failure condition.
#[cfg(unix)]
pub fn prepare_socket_parent(socket_path: &std::path::Path) -> std::io::Result<()> {
    let parent = socket_path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "daemon socket path must have a parent directory",
        )
    })?;
    // Inspect without following symlinks (CWE-59): only create when absent.
    if matches!(
        std::fs::symlink_metadata(parent),
        Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        // The data directory may itself be missing on daemon-first startup.
        // Create every new ancestor privately; never chmod existing entries.
        create_private_data_directory(parent)?;
    }
    validate_socket_parent(socket_path)
}

/// Fast status file path for zero-IPC reads (daemon writes, CLI reads directly).
/// Located next to socket for same permissions/lifecycle.
#[must_use]
pub fn fast_status_path() -> PathBuf {
    // Derive from socket path to ensure same directory
    let sock = socket_path();
    sock.with_file_name("omg.status")
}

/// Install marker file path (tracks first run for telemetry).
#[must_use]
pub fn installed_marker_path() -> PathBuf {
    data_dir().join(".installed")
}

fn test_mode_value(value: Option<&str>, debug_assertions: bool) -> bool {
    debug_assertions
        && value.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn native_test_data_dir_enabled() -> bool {
    test_mode_value(
        std::env::var("OMG_NATIVE_TEST_DATA_DIR").ok().as_deref(),
        cfg!(debug_assertions),
    )
}

/// Returns true if a debug/test binary is running in hermetic test mode.
///
/// Release binaries ignore `OMG_TEST_MODE`: an inherited environment variable
/// must never replace real package/runtime state with synthetic fixtures.
#[must_use]
pub fn test_mode() -> bool {
    test_mode_value(
        std::env::var("OMG_TEST_MODE").ok().as_deref(),
        cfg!(debug_assertions),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn data_creation_is_private_and_preserves_existing_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("new-parent");
        let data = parent.join("data");
        create_private_data_directory(&data).unwrap();
        for path in [&parent, &data] {
            assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o777, 0o700);
        }
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o775)).unwrap();
        create_private_data_directory(&data).unwrap();
        assert_eq!(std::fs::metadata(&data).unwrap().mode() & 0o777, 0o775);
        let file = root.path().join("file");
        std::fs::write(&file, b"preserve").unwrap();
        assert!(create_private_data_directory(&file).is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"preserve");
    }

    #[test]
    fn elevated_state_ignores_caller_data_and_cache_paths() {
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some("/untrusted/data")),
                ("OMG_DAEMON_DATA_DIR", Some("/untrusted/daemon")),
                ("OMG_CACHE_DIR", Some("/untrusted/cache")),
                ("XDG_DATA_HOME", Some("/untrusted/xdg-data")),
                ("XDG_CACHE_HOME", Some("/untrusted/xdg-cache")),
                ("SUDO_HOME", Some("/untrusted/home")),
                ("SUDO_USER", Some("root")),
            ],
            || {
                if crate::core::is_root() {
                    assert_eq!(data_dir(), PathBuf::from("/var/lib/omg"));
                    assert_eq!(daemon_data_dir(), PathBuf::from("/var/lib/omg"));
                    assert_eq!(cache_dir(), PathBuf::from("/var/cache/omg"));
                } else {
                    assert_eq!(data_dir(), PathBuf::from("/untrusted/data"));
                    assert_eq!(daemon_data_dir(), PathBuf::from("/untrusted/daemon"));
                    assert_eq!(cache_dir(), PathBuf::from("/untrusted/cache"));
                }
            },
        );
    }

    #[test]
    fn pacman_environment_overrides_cannot_control_root_paths() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::pacman_environment_overrides_cannot_control_root_paths",
        ) {
            return;
        }
        let overrides = [
            "OMG_PACMAN_CONF",
            "OMG_PACMAN_ROOT",
            "OMG_PACMAN_DB_DIR",
            "OMG_PACMAN_SYNC_DIR",
            "OMG_PACMAN_LOCAL_DIR",
            "OMG_PACMAN_CACHE_DIR",
            "OMG_PACMAN_CACHE_ROOT_DIR",
            "OMG_PACMAN_MIRRORLIST",
        ];
        let variables = overrides.map(|name| (name, Some("/untrusted/pacman")));
        temp_env::with_vars(variables, || {
            for name in overrides {
                if crate::core::is_root() {
                    assert!(env_path(name).is_none(), "root accepted {name}");
                } else {
                    assert_eq!(env_path(name), Some(PathBuf::from("/untrusted/pacman")));
                }
            }
            if crate::core::is_root() {
                assert_eq!(pacman_conf_path(), PathBuf::from("/etc/pacman.conf"));
                assert_eq!(pacman_root(), PathBuf::from("/"));
                #[cfg(feature = "arch")]
                assert!(!pacman_root_overridden());
            }
        });
    }

    #[test]
    fn root_protected_env_covers_every_state_override() {
        // A root process must never take a state, configuration, cache or
        // socket location from the caller. Asserting the predicate directly
        // keeps this deterministic: the process environment is never mutated,
        // so the check cannot perturb tests that run in parallel.
        for name in [
            "OMG_PACMAN_CONF",
            "OMG_PACMAN_ROOT",
            "OMG_PACMAN_DB_DIR",
            "OMG_PACMAN_SYNC_DIR",
            "OMG_PACMAN_LOCAL_DIR",
            "OMG_PACMAN_CACHE_DIR",
            "OMG_PACMAN_CACHE_ROOT_DIR",
            "OMG_PACMAN_MIRRORLIST",
            "OMG_CONFIG_DIR",
            "OMG_DATA_DIR",
            "OMG_CACHE_DIR",
            "OMG_DAEMON_DATA_DIR",
            "OMG_SOCKET_PATH",
        ] {
            assert!(is_root_protected_env(name), "root must ignore {name}");
        }

        // Unrelated variables are not silently swallowed by this guard; they
        // are handled (or deliberately not handled) elsewhere.
        for name in ["PATH", "HOME", "RUST_LOG", "OMG_TEST_MODE"] {
            assert!(
                !is_root_protected_env(name),
                "{name} must not be gated by the state-location guard"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn root_test_data_dir_requires_a_protected_owned_temporary_tree() {
        let fixture = tempfile::Builder::new()
            .tempdir_in("/tmp")
            .expect("temporary fixture");
        assert_eq!(
            trusted_root_test_data_dir(fixture.path()),
            crate::core::is_root(),
            "only a root-owned protected fixture may redirect root test state"
        );
        assert!(!trusted_root_test_data_dir(Path::new("/etc")));
        assert!(!trusted_root_test_data_dir(Path::new("/tmp/../etc")));

        let linked = fixture.path().join("linked");
        std::os::unix::fs::symlink("/etc", &linked).expect("symlink fixture");
        assert!(!trusted_root_test_data_dir(&linked));

        use std::os::unix::fs::PermissionsExt as _;
        let writable = fixture.path().join("writable");
        std::fs::create_dir(&writable).expect("writable fixture");
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777))
            .expect("set writable fixture mode");
        assert!(!trusted_root_test_data_dir(&writable));
    }

    #[test]
    fn native_test_data_dir_keeps_the_real_package_backend() {
        temp_env::with_vars(
            [
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_TEST_MODE", None),
            ],
            || {
                assert_eq!(native_test_data_dir_enabled(), cfg!(debug_assertions));
                assert!(!test_mode());
            },
        );
    }

    #[test]
    fn test_mode_requires_debug_build_and_explicit_truthy_value() {
        assert!(test_mode_value(Some("1"), true));
        assert!(test_mode_value(Some("TRUE"), true));
        assert!(!test_mode_value(Some("1"), false));
        assert!(!test_mode_value(Some("0"), true));
        assert!(!test_mode_value(Some(""), true));
        assert!(!test_mode_value(None, true));
    }

    #[test]
    #[serial_test::serial]
    fn elevated_home_uses_the_account_database() {
        let lookup = |user: &str| Some(PathBuf::from(format!("/var/home/{user}")));
        assert_eq!(
            elevated_home_from_lookup(Some("alice"), None, lookup),
            Some(PathBuf::from("/var/home/alice"))
        );
        assert_eq!(
            elevated_home_from_lookup(None, Some("bob"), lookup),
            Some(PathBuf::from("/var/home/bob"))
        );
        assert_eq!(
            elevated_home_from_lookup(Some("../root"), None, lookup),
            None
        );
        assert_eq!(
            elevated_home_from_lookup(Some("missing"), None, |_| None),
            None
        );
        // Conflicting SUDO_USER/DOAS_USER or invalid SUDO_USER must fail closed
        // instead of falling through to DOAS_USER.
        assert_eq!(
            elevated_home_from_lookup(Some("alice"), Some("bob"), lookup),
            None
        );
        assert_eq!(
            elevated_home_from_lookup(Some("../root"), Some("bob"), lookup),
            None
        );
        assert_eq!(
            elevated_home_from_lookup(Some("alice"), Some("alice"), lookup),
            Some(PathBuf::from("/var/home/alice"))
        );

        // Root config_dir resolution never consults XDG_CONFIG_HOME or HOME:
        // direct root defaults to /etc/omg, valid invoking user uses account DB,
        // and invalid/conflicting/missing/non-UTF-8 invoking user fails closed.
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some("/tmp/attacker-xdg")),
                ("HOME", Some("/tmp/attacker-home")),
            ],
            || {
                assert_eq!(
                    resolve_config_dir_with(
                        true,
                        Some(PathBuf::from("/tmp/omg-debug-fixture")),
                        None,
                        None,
                        Ok(None),
                        Ok(None),
                        lookup,
                    )
                    .expect("debug root fixture override"),
                    PathBuf::from("/tmp/omg-debug-fixture")
                );
                assert_eq!(
                    resolve_config_dir_with(
                        true,
                        None,
                        Some(PathBuf::from("/tmp/attacker-omg")),
                        Some(PathBuf::from("/tmp/attacker-xdg")),
                        Ok(None),
                        Ok(None),
                        lookup,
                    )
                    .expect("direct root defaults to /etc/omg"),
                    PathBuf::from(ROOT_CONFIG_DIR)
                );
                assert_eq!(
                    resolve_config_dir_with(
                        true,
                        None,
                        None,
                        None,
                        Ok(Some("alice".to_owned())),
                        Ok(None),
                        lookup,
                    )
                    .expect("validated sudo user resolves from passwd"),
                    PathBuf::from("/var/home/alice/.config/omg")
                );
                assert!(
                    resolve_config_dir_with(
                        true,
                        None,
                        None,
                        None,
                        Ok(Some("alice".to_owned())),
                        Ok(Some("bob".to_owned())),
                        lookup,
                    )
                    .is_err()
                );
                assert!(
                    resolve_config_dir_with(
                        true,
                        None,
                        None,
                        None,
                        Err(anyhow::anyhow!("bad utf8")),
                        Ok(None),
                        lookup
                    )
                    .is_err()
                );
                assert!(
                    resolve_config_dir_with(
                        true,
                        None,
                        None,
                        None,
                        Ok(Some("missing".to_owned())),
                        Ok(None),
                        |_| None,
                    )
                    .is_err()
                );
                assert_eq!(
                    resolve_config_dir_with(
                        false,
                        None,
                        Some(PathBuf::from("/tmp/user-omg")),
                        Some(PathBuf::from("/tmp/attacker-xdg")),
                        Ok(None),
                        Ok(None),
                        lookup,
                    )
                    .expect("unprivileged absolute OMG_CONFIG_DIR"),
                    PathBuf::from("/tmp/user-omg")
                );
                assert_eq!(
                    resolve_config_dir_with(
                        false,
                        None,
                        Some(PathBuf::from("relative/omg")),
                        Some(PathBuf::from("/tmp/attacker-xdg")),
                        Ok(None),
                        Ok(None),
                        lookup,
                    )
                    .expect("unprivileged relative OMG_CONFIG_DIR falls back"),
                    PathBuf::from("/tmp/attacker-xdg/omg")
                );
                assert!(
                    resolve_config_dir_with(false, None, None, None, Ok(None), Ok(None), lookup)
                        .expect("unprivileged fallback without xdg dir")
                        .ends_with(".config/omg")
                );
            },
        );
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_NATIVE_TEST_DATA_DIR", None::<&str>),
                ("OMG_CONFIG_DIR", Some("/tmp/omg-debug-cfg")),
            ],
            || {
                assert_eq!(root_debug_config_override(), None);
            },
        );
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_CONFIG_DIR", Some("/tmp/omg-debug-cfg")),
            ],
            || {
                assert_eq!(
                    root_debug_config_override(),
                    Some(PathBuf::from("/tmp/omg-debug-cfg"))
                );
            },
        );
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_CONFIG_DIR", Some("/etc/omg-rejected")),
            ],
            || {
                assert_eq!(root_debug_config_override(), None);
            },
        );
        #[cfg(unix)]
        {
            assert!(lookup_account_home("root").is_some());
        }
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;
            let invalid_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
            temp_env::with_var("OMG_TEST_NONUTF8_VAR", Some(invalid_utf8), || {
                assert!(read_utf8_env("OMG_TEST_NONUTF8_VAR").is_err());
            });
            temp_env::with_var("OMG_TEST_NONUTF8_VAR", Some("ok"), || {
                assert_eq!(
                    read_utf8_env("OMG_TEST_NONUTF8_VAR").unwrap().as_deref(),
                    Some("ok")
                );
            });
            temp_env::with_var_unset("OMG_TEST_NONUTF8_VAR", || {
                assert_eq!(read_utf8_env("OMG_TEST_NONUTF8_VAR").unwrap(), None);
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn empty_path_override_is_treated_as_unset() {
        temp_env::with_var("OMG_DATA_DIR", Some(""), || {
            assert!(!data_dir().as_os_str().is_empty());
        });
        temp_env::with_var("OMG_CACHE_DIR", Some(""), || {
            assert!(!cache_dir().as_os_str().is_empty());
        });
        temp_env::with_var("OMG_SOCKET_PATH", Some(""), || {
            assert!(socket_path().ends_with("omg.sock"));
        });
    }

    #[test]
    fn data_dir_is_non_empty() {
        let path = data_dir();
        assert!(!path.as_os_str().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn missing_tmp_fallback_stays_on_tmp_path() {
        let root = tempfile::tempdir().expect("private temporary root");
        assert_eq!(
            uid_temp_socket_path_in(424_243, root.path()),
            root.path().join("omg-424243/omg.sock")
        );
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn occupied_tmp_paths_divert_without_following_links() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("omg-101");
        std::fs::write(&file, b"untouched")?;
        let link = root.path().join("omg-102");
        std::os::unix::fs::symlink("missing", &link)?;
        for uid in [101, 102] {
            assert_eq!(
                uid_temp_socket_path_in(uid, root.path()),
                data_dir().join("run/omg.sock")
            );
        }
        assert_eq!(std::fs::read(file)?, b"untouched");
        assert_eq!(std::fs::read_link(link)?, PathBuf::from("missing"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn squatted_tmp_fallback_diverts_to_home_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().expect("private temporary root");
        let squat = root.path().join("omg-424242");
        std::fs::create_dir(&squat).expect("squat dir");
        std::fs::set_permissions(&squat, std::fs::Permissions::from_mode(0o777))
            .expect("insecure fixture mode");
        let sentinel = squat.join("sentinel");
        std::fs::write(&sentinel, b"unchanged").expect("fixture sentinel");
        let error = validate_socket_parent(&squat.join("omg.sock"))
            .expect_err("world-accessible socket parent must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let diverted = uid_temp_socket_path_in(424_242, root.path());
        assert_eq!(diverted, data_dir().join("run/omg.sock"));
        assert!(
            diverted.starts_with(data_dir()),
            "fallback must live under our own data dir: {}",
            diverted.display()
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
        std::fs::set_permissions(&squat, std::fs::Permissions::from_mode(0o700))
            .expect("secure fixture mode");
        assert_eq!(
            uid_temp_socket_path_in(424_242, root.path()),
            squat.join("omg.sock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepare_socket_parent_creates_nested_dirs_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().expect("temp dir");
        let socket = base.path().join("a").join("b").join("omg.sock");
        prepare_socket_parent(&socket).expect("nested prepare");
        validate_socket_parent(&socket).expect("nested validate");
        let mode = std::fs::metadata(socket.parent().expect("parent"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "socket dir must be owner-only");
        let ancestor_mode = std::fs::metadata(base.path().join("a"))
            .expect("ancestor metadata")
            .permissions()
            .mode();
        assert_eq!(
            ancestor_mode & 0o777,
            0o700,
            "new data ancestor must also be private"
        );
    }

    #[test]
    fn config_dir_is_non_empty() {
        let path = config_dir();
        assert!(!path.as_os_str().is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn relative_config_dir_falls_back_to_default() {
        let expected = temp_env::with_var_unset("OMG_CONFIG_DIR", config_dir);
        temp_env::with_var("OMG_CONFIG_DIR", Some("relative/path"), || {
            assert_eq!(config_dir(), expected);
        });
    }

    #[test]
    fn cache_dir_is_non_empty() {
        let path = cache_dir();
        assert!(!path.as_os_str().is_empty());
    }

    #[test]
    fn socket_path_names_the_socket_file() {
        temp_env::with_var_unset("OMG_SOCKET_PATH", || {
            let path = socket_path();
            assert!(path.to_string_lossy().contains("omg.sock"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn temp_socket_fallback_is_scoped_to_the_uid() {
        let root = tempfile::tempdir().expect("private temporary root");
        assert_eq!(
            uid_temp_socket_path_in(42, root.path()),
            root.path().join("omg-42/omg.sock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_parent_is_created_private_and_validated() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temp dir");
        let socket = directory.path().join("runtime/omg.sock");

        prepare_socket_parent(&socket).expect("prepare socket parent");
        validate_socket_parent(&socket).expect("validate socket parent");

        let mode = std::fs::metadata(socket.parent().expect("socket parent"))
            .expect("parent metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn group_accessible_socket_parent_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temp dir");
        let parent = directory.path().join("runtime");
        std::fs::create_dir(&parent).expect("create runtime dir");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o750))
            .expect("set insecure mode");

        let error = validate_socket_parent(&parent.join("omg.sock"))
            .expect_err("group-accessible runtime dir must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn fast_status_path_sits_next_to_the_socket() {
        temp_env::with_var_unset("OMG_SOCKET_PATH", || {
            let status = fast_status_path();
            assert!(status.to_string_lossy().contains("omg.status"));
        });
    }

    #[test]
    fn installed_marker_lives_in_the_data_dir() {
        let marker = installed_marker_path();
        assert!(marker.to_string_lossy().contains(".installed"));
    }

    #[test]
    fn pacman_root_default_is_absolute() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::pacman_root_default_is_absolute",
        ) {
            return;
        }
        temp_env::with_var_unset("OMG_PACMAN_ROOT", || {
            let root = pacman_root();
            assert_eq!(root, PathBuf::from("/"));
        });
    }

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn pacman_paths_honor_rootdir_and_dbpath_from_configuration() {
        const NAME: &str =
            "core::paths::tests::pacman_paths_honor_rootdir_and_dbpath_from_configuration";
        if crate::config::Settings::rerun_test_unprivileged(NAME)
            || crate::core::testing::run_isolated_test(NAME)
        {
            return;
        }
        assert!(!crate::core::is_root(), "fixture requires an ordinary user");
        let directory = tempfile::tempdir().expect("temporary config directory");
        let config = directory.path().join("pacman.conf");
        std::fs::write(&config, "[options]\nRootDir = /srv/arch-root\n")
            .expect("write pacman config");

        temp_env::with_vars(
            [
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                ("OMG_PACMAN_ROOT", None::<&std::ffi::OsStr>),
                ("OMG_PACMAN_DB_DIR", None::<&std::ffi::OsStr>),
            ],
            || {
                assert_eq!(
                    pacman_root_result().unwrap(),
                    PathBuf::from("/srv/arch-root")
                );
                assert_eq!(
                    pacman_db_dir_result().unwrap(),
                    PathBuf::from("/srv/arch-root/var/lib/pacman")
                );
                set_test_overrides(Some(PathBuf::from("/srv/test-root")), None);
                let overridden_db = pacman_db_dir_result();
                reset_test_overrides();
                assert_eq!(
                    overridden_db.unwrap(),
                    PathBuf::from("/srv/test-root/var/lib/pacman")
                );
            },
        );

        std::fs::write(
            &config,
            "[options]\nRootDir = /srv/arch-root\nDBPath = /srv/pacman-db\n",
        )
        .expect("rewrite pacman config");
        temp_env::with_vars(
            [
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                ("OMG_PACMAN_ROOT", None::<&std::ffi::OsStr>),
                ("OMG_PACMAN_DB_DIR", None::<&std::ffi::OsStr>),
            ],
            || {
                assert_eq!(
                    pacman_db_dir_result().unwrap(),
                    PathBuf::from("/srv/pacman-db")
                );
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn privileged_pacman_override_rejects_writable_and_symlinked_directories() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::privileged_pacman_override_rejects_writable_and_symlinked_directories",
        ) {
            return;
        }
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir().expect("temporary pacman path");
        let writable = temp.path().join("writable");
        std::fs::create_dir(&writable).expect("create writable directory");
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777))
            .expect("set writable mode");
        temp_env::with_var("OMG_PACMAN_DB_DIR", Some(writable.as_os_str()), || {
            assert!(pacman_env_dir("OMG_PACMAN_DB_DIR", true).is_none());
        });

        let trusted_target = temp.path().join("target");
        std::fs::create_dir(&trusted_target).expect("create target directory");
        std::fs::set_permissions(&trusted_target, std::fs::Permissions::from_mode(0o700))
            .expect("set target mode");
        let linked = temp.path().join("linked");
        symlink(&trusted_target, &linked).expect("link override");
        temp_env::with_var("OMG_PACMAN_DB_DIR", Some(linked.as_os_str()), || {
            assert!(pacman_env_dir("OMG_PACMAN_DB_DIR", true).is_none());
        });
    }

    #[test]
    #[serial_test::serial]
    fn pacman_db_dir_honors_test_override() {
        set_test_overrides(None, Some(PathBuf::from("/srv/override-db")));
        let resolved = pacman_db_dir();
        reset_test_overrides();
        assert_eq!(resolved, PathBuf::from("/srv/override-db"));
    }

    #[test]
    fn pacman_db_dir_defaults_under_the_root() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::pacman_db_dir_defaults_under_the_root",
        ) {
            return;
        }
        temp_env::with_var_unset("OMG_PACMAN_DB_DIR", || {
            let db = pacman_db_dir();
            assert_eq!(db, PathBuf::from("/var/lib/pacman"));
        });
    }

    #[test]
    fn pacman_sync_dir_defaults_under_the_db_dir() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::pacman_sync_dir_defaults_under_the_db_dir",
        ) {
            return;
        }
        temp_env::with_var_unset("OMG_PACMAN_SYNC_DIR", || {
            let sync = pacman_sync_dir();
            assert_eq!(sync, pacman_db_dir().join("sync"));
        });
    }

    #[test]
    fn pacman_local_dir_defaults_under_the_db_dir() {
        if crate::core::testing::run_isolated_test(
            "core::paths::tests::pacman_local_dir_defaults_under_the_db_dir",
        ) {
            return;
        }
        temp_env::with_var_unset("OMG_PACMAN_LOCAL_DIR", || {
            let local = pacman_local_dir();
            assert_eq!(local, pacman_db_dir().join("local"));
        });
    }
}
